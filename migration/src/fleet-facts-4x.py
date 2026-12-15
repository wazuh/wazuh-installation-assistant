#!/usr/bin/env python3
"""fleet-facts-4x.py - capture, on the running 4.x manager, the per-agent facts that predict
whether a remote upgrade to 5.0 will work and that a 5.0 manager can no longer answer.

Run it BEFORE the 4.x manager is stopped for the migration. It only reads (GET requests).

What it records per agent (output: one JSON file, see --out):
  dialed      the manager address(es) the agent has in <client><server><address>, from the agent's
              live configuration (GET /agents/{id}/config/agent/client). The 5.0 listener
              certificate must carry every one of them in its subjectAltName.
  protocol    tcp/udp of the legacy session
  upgrade_module  the agent's own <agent-upgrade> block (enabled, ca_verification)
  openssl / curl  whether the inventory lists the package (Linux; curl-minimal counts as curl); without the
              openssl command a remote upgrade ends "upgraded but verifying nothing"; "unknown" when the
              agent's inventory is empty (never connected, not sent yet, or kept by another 4.x node)
  version, os, arch, groups, status, lastKeepAlive  as the 4.x manager knew them
  client, buffer, labels  (arm ag1) the agent's whole live <client>, <client_buffer> and <labels>
              blocks: the input of the ossec.conf conversion to 5.0. A 5.0 manager cannot read them
              (GET /agents/{id}/config/... answers 404 for a 5.0 manager), so they exist only here.

Python standard library only.

  WAZUH_API_PASSWORD=... ./fleet-facts-4x.py --api https://localhost:55000 --user wazuh --insecure --out fleet-facts.json
"""
import argparse
import base64
import json
import re
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


STATS = {"calls": 0, "throttled": 0}



def usable_address(a):
    """An IP address, or a host name (letters, digits, dots and hyphens, at most 253 characters)."""
    import ipaddress
    a = str(a)
    try:
        ipaddress.ip_address(a)
        return True
    except ValueError:
        return bool(re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", a))

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api", default="https://localhost:55000")
    ap.add_argument("--user", default="wazuh")
    ap.add_argument("--password-file", help="file holding the API password; default: env WAZUH_API_PASSWORD")
    ap.add_argument("--ca", help="CA bundle to verify the API certificate")
    ap.add_argument("--insecure", action="store_true", help="do not verify the API certificate (4.x ships a self-signed one)")
    ap.add_argument("--out", default="fleet-facts.json")
    a = ap.parse_args()

    pw = open(a.password_file).read().strip() if a.password_file else os.environ.get("WAZUH_API_PASSWORD")
    if not pw:
        sys.exit("no API password: set WAZUH_API_PASSWORD or --password-file")
    if a.insecure:
        ctx = ssl._create_unverified_context()
    else:
        ctx = ssl.create_default_context(cafile=a.ca)
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)  # Python 3.13+: keep the 4.x root CA (no Key Usage); chain still checked

    auth = {"token": None, "logins": 0}

    def call(path, token=None, basic=None, method="GET", again=True):
        if token:
            token = auth["token"] or token      # the token of the last login
        req = urllib.request.Request(a.api + path, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        if basic:
            req.add_header("Authorization", "Basic " + base64.b64encode(basic.encode()).decode())
        # (arm ag1) The 4.x API allows 300 requests per minute by default (api.yaml
        # access.max_request_per_minute) and answers HTTP 429 / error 6001 beyond it. Six calls per
        # agent reach that at 50 agents, so the capture waits and retries instead of recording the
        # refusal as the agent's configuration.
        code = 200
        for attempt in range(30):
            try:
                with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
                    body = r.read().decode()
            except urllib.error.HTTPError as e:
                body, code = e.read().decode(), e.code
                if e.code == 429 or '"error": 6001' in body or "Maximum number of requests per minute" in body:
                    STATS["throttled"] += 1
                    time.sleep(5)
                    continue
            break
        STATS["calls"] += 1
        # The 4.x token expires (auth_token_exp_timeout, 900 s by default) long before a large fleet is read: every call
        # after it answered 401, and those agents were written with empty facts. Log in again and repeat the call once.
        if code == 401 and token and again:
            auth["token"] = login()
            auth["logins"] += 1
            return call(path, token, basic, method, again=False)
        try:
            return json.loads(body)
        except ValueError:
            return {"error": -1, "raw": body}

    def login():
        t = call("/security/user/authenticate", basic=f"{a.user}:{pw}", method="POST").get("data", {}).get("token")
        if not t:
            sys.exit("authentication failed")
        return t

    token = auth["token"] = login()

    agents, offset = [], 0
    while True:
        r = call(f"/agents?limit=500&offset={offset}&select=id,name,version,status,group,ip,registerIP,"
                 "lastKeepAlive,node_name,os.platform,os.name,os.version,os.major,os.minor,os.arch,os.uname", token)
        items = r["data"]["affected_items"]
        agents += items
        offset += len(items)
        if offset >= r["data"]["total_affected_items"] or not items:
            break

    unread = []     # the active agents whose live client configuration (the manager address they dial) was not read
    facts = {"captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "source_api": a.api, "agents": {}}
    for ag in agents:
        if ag["id"] == "000":
            continue
        f = {"name": ag["name"], "version": ag.get("version"), "status": ag.get("status"),
             "groups": ag.get("group", []), "ip": ag.get("ip"), "os": ag.get("os", {}),
             "lastKeepAlive": ag.get("lastKeepAlive"), "dialed": [], "protocol": [], "notes": [],
             "node4": ag.get("node_name")}      # the Wazuh 4.x manager the agent reported to (a cluster's node)
        if ag.get("status") == "active":
            c = call(f"/agents/{ag['id']}/config/agent/client", token)
            servers = (c.get("data") or {}).get("client", {}).get("server", [])
            f["dialed"] = []
            for s in servers:            # what an agent reports is not trusted: an IP address or a host name only
                ad = s.get("address")
                if not ad:
                    continue
                if usable_address(ad):
                    f["dialed"].append(ad)
                else:
                    f["notes"].append("a manager address this agent reported is neither an IP address nor a host name; "
                                      "left out: %r" % str(ad)[:80])
                    print("WARNING: agent %s reported a manager address that is neither an IP address nor a host name; "
                          "it is left out: %r" % (ag["id"], str(ad)[:80]), file=sys.stderr)
            f["protocol"] = sorted({s.get("protocol", "") for s in servers})
            if not servers:
                f["notes"].append("live client configuration not readable: " + json.dumps(c)[:200])
                unread.append(ag["id"])
            f["client"] = (c.get("data") or {}).get("client")
            for comp, conf in (("agent", "buffer"), ("agent", "labels")):
                r2 = call(f"/agents/{ag['id']}/config/{comp}/{conf}", token)
                f[conf] = (r2.get("data") or {}).get(conf) if r2.get("error", 0) == 0 else {"error": r2.get("detail") or r2.get("message")}
            w = call(f"/agents/{ag['id']}/config/wmodules/wmodules", token)
            for m in (w.get("data") or {}).get("wmodules", []):
                if "agent-upgrade" in m:
                    f["upgrade_module"] = m["agent-upgrade"]
        else:
            f["notes"].append("agent not active: live configuration not readable")
        if ag.get("status") == "never_connected":
            f["openssl"] = f["curl"] = "unknown"     # it never sent an inventory: nothing is known of its packages
        elif (ag.get("os") or {}).get("platform") not in ("windows", "darwin"):
            for pkg in ("openssl", "curl", "curl-minimal"):
                if pkg == "curl-minimal" and f["curl"] is not None:
                    continue
                # curl-minimal: the package of /usr/bin/curl on Amazon Linux 2023, Fedora and RHEL 9 and later
                p = call(f"/syscollector/{ag['id']}/packages?name={urllib.parse.quote(pkg)}&select=name,version", token)
                items = (p.get("data") or {}).get("affected_items")
                f["curl" if pkg == "curl-minimal" else pkg] = (items[0]["version"] if items else None) if items is not None else "unknown"
            if f["openssl"] is None or f["curl"] is None:
                # an empty inventory (not sent yet, or kept by another 4.x node) says nothing of a package: not known
                p = call(f"/syscollector/{ag['id']}/packages?limit=1&select=name", token)
                if not (p.get("data") or {}).get("total_affected_items"):
                    for pkg in ("openssl", "curl"):
                        if f[pkg] is None:
                            f[pkg] = "unknown"
        facts["agents"][ag["id"]] = f

    facts["capture"] = {"api_calls": STATS["calls"], "throttled_retries": STATS["throttled"], "logins_again": auth["logins"],
                        "client_not_read": unread}
    print(f"{STATS['calls']} API calls, {STATS['throttled']} answered 'too many requests' and were retried after 5 s")
    if auth["logins"]:
        print(f"the Server API token expired: logged in again {auth['logins']} time(s)")
    if unread:
        print(f"CLIENT NOT READ {len(unread)}: " + ", ".join(unread))
    with open(a.out, "w") as fh:
        json.dump(facts, fh, indent=1, sort_keys=True)
    addrs = sorted({d for f in facts["agents"].values() for d in f["dialed"]})
    print(f"{len(facts['agents'])} agents written to {a.out}")
    print("distinct manager addresses the fleet dials:", ", ".join(addrs) or "(none readable)")
    for i, f in sorted(facts["agents"].items()):
        print(f"  {i} {f['name']:<24} {str(f['version']):<16} dials={','.join(f['dialed']) or '?'} "
              f"openssl={f.get('openssl', 'n/a')} curl={f.get('curl', 'n/a')} "
              f"upgrade_module={json.dumps(f.get('upgrade_module', {}))}")


if __name__ == "__main__":
    try:
        main()
    except (urllib.error.URLError, OSError) as e:
        # B12 (E25-cluster-rpm F-d): a stopped 4.x Server API refuses the connection: one plain line, no traceback
        sys.exit("fleet facts: the Wazuh 4.x Server API did not answer (%s)" % (getattr(e, "reason", None) or e))
