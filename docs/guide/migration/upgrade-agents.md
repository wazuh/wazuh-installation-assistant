# Upgrade the agents

After the import, your agents connect to Wazuh 5.0.1 as Wazuh 4.x agents. This step upgrades them to Wazuh 5.0.1. You can
also upgrade an agent yourself, without the tool: see [Upgrading a Wazuh agent manually](upgrade-agents-by-hand.md).

## Pointing the Wazuh agents to Wazuh 5.0

After the import, your agents still send to the address they used for Wazuh 4.x. Wazuh 4.x cannot change an agent's
manager address from the manager (the shared `agent.conf` only takes `force_reconnect_interval` in `<client>`), so this
step is yours. Do it once the import says "Your agents are registered". On the same machine there is nothing to do: the
address stays.

**The simplest: move the address.** Give the address your agents use to the Wazuh 5.0.1 machine: move the DNS name,
the Elastic IP, the NAT rule or the load balancer target. Nothing changes on the agents: they reconnect by themselves,
without a restart. Then, once they show as connected, run `sudo ./wazuh-migrate.sh import --upgrade-agents`.

**Or change the address on each agent.** In the agent's `ossec.conf`, inside `<client><server>`, change the
`<address>` line from the Wazuh 4.x address to the Wazuh 5.0.1 one, then restart the agent. For example, from
`192.0.2.10` to `192.0.2.51`:

```xml
<client>
  <server>
    <address>192.0.2.51</address>
```

| System | File | Restart |
| - | - | - |
| Linux | `/var/ossec/etc/ossec.conf` | `sudo systemctl restart wazuh-agent` |
| Windows | `C:\Program Files (x86)\ossec-agent\ossec.conf` | `Restart-Service WazuhSvc` (PowerShell, as Administrator) |
| macOS | `/Library/Ossec/etc/ossec.conf` | `sudo /Library/Ossec/bin/wazuh-control restart` |

With many agents, make this change with your own tools (Ansible, a Windows GPO, ...). The restart drops the events the
agent kept while Wazuh 4.x was stopped. The tool cannot see this change, so name these agents by their IDs when you
upgrade them:

```
sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 001,003
```

The import's report, `/root/wazuh-migrate/import/report.md`, has this section with your addresses and agent IDs filled
in. Do not remove `client.keys` on the agents: each agent connects on port `1514` with its key, without enrolling again.

## Run it

Once your agents show as connected to Wazuh 5.0.1, run on the Wazuh 5.0.1 machine (the master on a cluster):

```
sudo ./wazuh-migrate.sh import --upgrade-agents
```

For a Wazuh 5.0.1 that is not a published release, say where its agent upgrade packages are (see
[Agent upgrade packages](#agent-upgrade-packages)):

```
sudo ./wazuh-migrate.sh import --upgrade-agents --packages https://ADDRESS/wpk/
```

Agents that reach Wazuh 5.0.1 at the same address as on 4.x need nothing more, when the Wazuh 5.0.1 certificate
carries that address. An agent whose manager address you changed (by name or IP address) needs `--agents-moved` with
its ID: the tool cannot see the change, so only the agents you name are asked (see
[Agents that reach the manager by a name](#agents-that-reach-the-manager-by-a-name) and
[Adding an address to the Wazuh manager certificate](#adding-an-address-to-the-wazuh-manager-certificate)).

On a cluster, run it on the Wazuh 5.0.1 master. It upgrades the agents of every manager.

## Which agents it upgrades

It upgrades Linux agents installed from `.deb` or `.rpm` packages (x86_64 and ARM64), Windows agents, and macOS agents
(Intel and Apple silicon). There is no Wazuh 5.0.1 upgrade package for the other systems (Solaris, AIX, HP-UX, BSD):
the run names such agents and leaves them on Wazuh 4.x.

The Wazuh 5.0.1 agent package installs only over a Wazuh 4.14.x agent. The tool takes an older agent (4.10 or 4.12,
for example) to 4.14 first, then to Wazuh 5.0.1, when it finds the 4.14 package: on packages.wazuh.com, or in your
own location (`--packages`). When it does not, the agent's line says so: upgrade that agent to 4.14 first, on Wazuh 4.x
before the export or by hand (see
[Before you start: the agent must run 4.14](upgrade-agents-by-hand.md#before-you-start-the-agent-must-run-414)), then
run the command again.

## What happens

- It upgrades the agents in waves, the Windows agents first. The first wave takes one agent of each operating system:
  it tries the package before the others get it. The other agents follow once the first agent of their system has
  upgraded. Each wave can wait up to one check-in (15 minutes by default), so a few agents can take about 30 minutes.
- After an agent upgrades, the tool sets its groups' files for Wazuh 5.0.1, so the agent reloads its settings once, and
  the events it sends in those few seconds can be lost.
- It reports each agent: upgraded, failed (with why), or still on Wazuh 4.x and why (for example, not connected).
- It ends with how many agents were upgraded.
- When none was upgraded, or one failed, it says so and exits with code 1. An agent that failed keeps working as a
  Wazuh 4.x agent.
- An agent that upgraded but was not yet seen checking the manager's identity (the check reads the indexer, which can
  be busy) is said apart, as "upgraded, not yet proven": it runs Wazuh 5.0.1. Run the same command again to prove it.
- When it upgraded some agents and others stay on Wazuh 4.x (not connected, or waiting for something you do), it exits
  with code 4, so that a script can tell it from a full upgrade. The "To do later" list says what each one needs.
- Run it again later for the agents that were not connected.

### The wait

A Wazuh 4.x agent gets its upgrade when it next checks in with the manager, every 15 minutes by default. So a run can
wait that long for each wave of agents. The screen says so, with how long it should take at most: one check-in and a
couple of minutes for each wave still waited for, for example "it should end within about 20 min". A run gives up
waiting after six hours; the screen says that time only when it comes first, in UTC, with the day when
it is not today.

- The wait's line is said again only when it changes (an agent upgraded, another agent waited for), or after ten
  minutes. In a terminal it is updated in place.
- The wait names the agents of a later wave too, and why they wait, for example "waiting for 002, 004, then 003,
  after the first agent of the same system".
- An agent that fails is said when it fails, with why. The agent's own upgrade log has the details:
  `/var/ossec/logs/upgrade.log` on Linux, `upgrade\upgrade.log` in the agent's folder on Windows,
  `/Library/Ossec/logs/upgrade.log` on macOS. "The manager is not reachable at ADDRESS:1517" there means that
  something between the agent and the managers (a load balancer, proxy or firewall) does not forward port `1517`.
- While it waits, an import refuses to start and says that the agent upgrade is running.

### The counts

The count on each line is the same as on the last line. It counts every agent, those already on Wazuh 5.0.1 included,
but not those that never connected:

- "Agents on Wazuh 5.0.1: 3 of 4 (2 of them before this run)" when some were already on Wazuh 5.0.1 when the run began.
- "Agents upgraded: 1 of 4" when none was.

### Stop it

Ctrl-C stops it:

- Agents already upgraded stay on Wazuh 5.0.1.
- Agents not asked yet keep working as Wazuh 4.x agents.
- An agent already asked may still upgrade in the next minutes.
- The same command goes on later.

### When nothing is upgraded

A run that upgrades nothing says so. An agent already on Wazuh 5.0.1 (upgraded by an earlier run or by hand) is "already
on Wazuh 5.0.1". The last line says how many were so before this run, for example "4 of 4 agent(s) on Wazuh 5.0.1 (3 of
them before this run)", or that all were already on Wazuh 5.0.1.

### The end of the run

After the counts comes one "To do later" list, with each agent left on Wazuh 4.x and what to do. Most often: change
its manager address, then run the command with `--agents-moved` and its ID. When some agents use a name, one line
says that you can also upgrade them by hand.

Each agent's line is also:

- in the report, `/root/wazuh-migrate/import/report.md`, section "Agent upgrade", with its own "To do later" for the
  agents. The import's "Point your agents ..." line gives way to it.
- in `/root/wazuh-migrate/import/fleet/report.json`, which every run refreshes. For an agent upgraded by hand it shows
  the address the agent uses now, when Wazuh 5.0.1 can read it, never its 4.x one. The 4.x address is kept apart as
  `dialed_4x`. At the end of each run, every agent on Wazuh 5.0.1 gets what the run's check read from it: the address it
  uses now under `dialed` (also for an agent this run upgraded), and a line `now` with its version, its status and the
  address it uses.

### Manager restarts

On a cluster, every Wazuh 5.0.1 manager is set to the package location, over SSH. The import sets it before the agents come
in. When it was not set then (a location given or found only later), setting it restarts each manager once, and the
screen says so. Connected agents reconnect within seconds, and the events they sent just before the restart may be
lost.

A later import with nothing changed restarts no manager, also after `--upgrade-agents`: the group files the upgrade
set for Wazuh 5.0.1 agents stay as they are while the Wazuh 4.x file is the same. When an import does restart a manager,
its last lines say that the agents it cut off a moment ago are reconnecting by themselves. There is nothing to point
anywhere.

## After the upgrade

An upgraded agent keeps its Wazuh 4.x `ossec.conf`. From its `<client>` block, Wazuh 5.0.1 reads only `<server>` and
`<enrollment>`. It ignores the other options there, and the agent's log has a warning for each one at every start
("... inside the legacy <client> block is ignored").

Move these options from `<client>` into an `<agent>` block of the same `ossec.conf`:

- `<config-profile>`. Until you move it, the agent has no profile, so the `<agent_config profile="...">` blocks in
  its groups' `agent.conf` do not apply to it (for example extra files to monitor, log files or SCA policies).
- `<notify_time>` and `<auto_restart>`. Until you move them, the agent uses the Wazuh 5.0.1 defaults.
- `<disable-active-response>`. Until you move it, it is ignored, so active response runs again on an agent where
  you had turned it off.

`<time-reconnect>` and `<crypto_method>` have no effect on Wazuh 5.0.1. You can remove them.

For example, from:

```xml
<client>
  <server>
    <address>192.0.2.51</address>
  </server>
  <config-profile>ubuntu, ubuntu24</config-profile>
  <notify_time>20</notify_time>
  <time-reconnect>60</time-reconnect>
  <auto_restart>yes</auto_restart>
  <disable-active-response>yes</disable-active-response>
  <crypto_method>aes</crypto_method>
</client>
```

to:

```xml
<client>
  <server>
    <address>192.0.2.51</address>
  </server>
</client>
<agent>
  <config-profile>ubuntu, ubuntu24</config-profile>
  <notify_time>20</notify_time>
  <auto_restart>yes</auto_restart>
  <disable-active-response>yes</disable-active-response>
</agent>
```

Then restart the agent:

| System | File | Restart |
| - | - | - |
| Linux | `/var/ossec/etc/ossec.conf` | `sudo systemctl restart wazuh-agent` |
| Windows | `C:\Program Files (x86)\ossec-agent\ossec.conf` | `Restart-Service WazuhSvc` (PowerShell, as Administrator) |
| macOS | `/Library/Ossec/etc/ossec.conf` | `sudo /Library/Ossec/bin/wazuh-control restart` |

The "To do later" list of `--upgrade-agents` names the upgraded agents whose profile matches a
`<agent_config profile="...">` block of their groups.

## Agents that reach the manager by a name

If your agents use a name to reach the manager (for example `manager.example.com`) and you point that name to the
Wazuh 5.0.1 machine, they connect. But their upgrade to Wazuh 5.0.1 works only through an address that is in the Wazuh 5.0.1
certificate. The certificate is what agents check to trust the manager.

The way that works on an installed Wazuh 5.0.1:

1. Change each such agent's manager address to the Wazuh 5.0.1 manager's IP address. It is the `<address>` inside
   `<client><server>` in the agent's `ossec.conf`. Then restart the agent.
2. Run the upgrade with the IDs of the agents you changed:

   ```
   sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 003
   ```

   Several IDs go together, separated by commas, for example `--agents-moved 003,005`. Only the agents you name are
   asked.

The other ways: put the name in the certificate when you install Wazuh 5.0.1 (`-as|--agent-san`), or add it later (see
[Adding an address to the Wazuh manager certificate](#adding-an-address-to-the-wazuh-manager-certificate)).

On a cluster, the name must also lead the tool to the node the agent reaches. Most often the tool knows it from the
import (the Wazuh 5.0.1 node that took the agent's Wazuh 4.x manager). When it does not, and the Wazuh 5.0.1 master
cannot resolve the name, the agent's line says so: make the master resolve the name (DNS, or its hosts file), or say
which node it reaches with `--node-address NODE=NAME`, once per node, for example:

```
sudo ./wazuh-migrate.sh import --upgrade-agents --node-address worker-1=wazuh-worker.example.com
```

NODE is the Wazuh 5.0.1 node's name, as the cluster lists it.

The tool never asks such an agent on a guess. Wazuh 5.0.1 cannot see which address a Wazuh 4.x agent uses now, and an
agent asked while it still uses the name fails about 15 minutes later (a Windows agent installs Wazuh 5.0.1 and then
cannot connect). So `--upgrade-agents` says, per agent, when it still uses a name the certificate does not carry. Its
line gives both ways, each with its command: change the agent's manager address, or add the name to the certificate,
which changes nothing on the agent. For example:

```
003 (acme-w-01) uses the name mgr2.acme.lab: change its manager address to 192.0.2.51, then run: sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 003; or, with nothing to change on the agent, add mgr2.acme.lab to the Wazuh 5.0.1 certificate (migration guide, "Adding an address to the Wazuh manager certificate"), then run: sudo ./wazuh-migrate.sh import --upgrade-agents
```

After those lines, one line says that you can also upgrade them by hand later (see
[Upgrading a Wazuh agent manually](upgrade-agents-by-hand.md)).

A later export, taken after the agents moved, knows no address for them. The import keeps the ones the earlier file
had.

## Adding an address to the Wazuh manager certificate

An agent upgraded to Wazuh 5.0.1 checks that the address it uses for the manager is in the manager's certificate. If it
is not, the Linux installer stops and the agent stays on Wazuh 4.x, and a Windows agent installs Wazuh 5.0.1 and then
cannot connect. This happens when the agents reach the manager through an address that is not on its network
interfaces: an Elastic IP or a public address (an AMI), a NAT rule, a load balancer, or a DNS name.

So `--upgrade-agents` never upgrades such an agent on a guess. It names it, on the screen and in the "To do later"
list, for example:

```
002 (acme-win-01): on Wazuh 4.x it reached the manager at 203.0.113.40, which the Wazuh 5.0.1 certificate does not carry, so its upgrade would fail while it dials that address (a Windows agent would upgrade and then not connect): change its manager address to 10.0.0.5 (if you have not already), then run: sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 002; only if 203.0.113.40 now leads to this Wazuh 5.0.1 deployment (an address moved here, such as an Elastic IP), add it to the certificate instead (migration guide, "Adding an address to the Wazuh manager certificate"), then run: sudo ./wazuh-migrate.sh import --upgrade-agents
```

First choice: change the agent's manager address to the one the line gives, then name the agent with `--agents-moved`
(the tool cannot see the change). Add the old address to the certificate only when it now leads to this Wazuh 5.0.1
deployment, for example an Elastic IP or a DNS name you moved to it.

An address of your Wazuh 4.x managers that is not a host of this Wazuh 5.0.1 deployment never leads to it. For an
agent that used one, the line gives only the new address, for example:

```
003 (acme-w-01): on Wazuh 4.x it reached the Wazuh 4.x manager at 192.0.2.20, which is not a host of this Wazuh 5.0.1 deployment: change its manager address to 192.0.2.21 (if you have not already), then run: sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 003
```

To add an address to the certificate, on the Wazuh 5.0.1 manager (on a cluster, on each manager node the agents
reach). Steps 1 and 2 change nothing: do them first, and go on only when step 2 says the manager can issue the new
certificate. Without that key, the manager cannot issue it and does not start again.

1. See the names and addresses the certificate carries now:

   ```
   sudo openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout -ext subjectAltName
   ```

2. Check that the manager has the key of the CA that signed its certificates. It issues the new certificate with it:

   ```
   sudo ls -l /etc/wazuh-manager/ca/
   ```

   When `root-ca.key` is there (a manager that made its own certificates at installation), go on with step 3.

   When it is not (most often a Wazuh 5.0.1 installed with the installation assistant), place the CA there first.
   The installation assistant keeps it out of `wazuh-install-files.tar`: `root-ca.pem` and `root-ca.key` are in the
   folder `wazuh-ca` next to `wazuh-install.sh` on the machine where you made the certificates (`-g`), usually
   `/root/wazuh-ca`, or in the folder you set in `WAZUH_CA_DIR`. Use the Wazuh 5.0.1 CA, never the Wazuh 4.x one. On a
   cluster, copy both files from that machine to `/root/wazuh-ca` of each manager node you run these steps on. Check
   that it is the CA of this manager's certificates: the two lines must be the same.

   ```
   sudo openssl x509 -in /root/wazuh-ca/root-ca.pem -noout -fingerprint -sha256
   sudo openssl x509 -in /etc/wazuh-manager/certs/root-ca.pem -noout -fingerprint -sha256
   ```

   If they differ, stop here: this CA did not sign the manager's certificates, and the manager would not start with a
   certificate it issues. Change the agents' manager address instead. If they are the same:

   ```
   sudo install -d -m 0700 -o root -g root /etc/wazuh-manager/ca
   sudo install -m 0644 -o root -g root /root/wazuh-ca/root-ca.pem /etc/wazuh-manager/ca/root-ca.pem
   sudo install -m 0400 -o root -g root /root/wazuh-ca/root-ca.key /etc/wazuh-manager/ca/root-ca.key
   ```

   On a node other than the one where you made the certificates, delete the copied `/root/wazuh-ca` afterwards.

   Remove the key again at step 7: whoever holds it can make certificates your agents trust.

3. Keep a copy of the certificates, to go back if anything goes wrong:

   ```
   sudo cp -a /etc/wazuh-manager/certs /root/wazuh-manager-certs.before-san
   ```

4. Stop the manager:

   ```
   sudo systemctl stop wazuh-manager
   ```

5. In `/etc/wazuh-manager/local.env` (owner root, mode `600`; create it with
   `sudo install -m 600 -o root -g root /dev/null /etc/wazuh-manager/local.env` if it is not there), set
   `WAZUH_MANAGER_REMOTED_CERT_SANS` to every entry the first step showed (without `localhost`, `127.0.0.1` and
   `::1`, which are always added), plus the address your agents dial. One line, entries separated by commas, for
   example:

   ```
   WAZUH_MANAGER_REMOTED_CERT_SANS=DNS:wazuh,IP:192.0.2.10,IP:203.0.113.40
   ```

   Write `DNS:` before a name and `IP:` before an address (the first step shows `IP Address:`). When the line is
   already there, add the new entry at its end. The list replaces the names the manager finds by itself, so leave
   none of them out.

6. Remove the agent listener's certificate, have the manager issue a new one from the same CA, and publish its CA
   bundle again (on a cluster, the last command on the master only):

   ```
   sudo rm -f /etc/wazuh-manager/certs/remoted.pem /etc/wazuh-manager/certs/remoted-key.pem
   sudo /var/wazuh-manager/bin/wazuh-manager-resolve-credentials --install
   sudo /var/wazuh-manager/bin/wazuh-manager-certs stamp
   ```

   Check that the new certificate is there and carries the address before you start the manager:

   ```
   sudo openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout -ext subjectAltName
   ```

   If the file is not there, put the copy of step 3 back
   (`sudo cp -a /root/wazuh-manager-certs.before-san/. /etc/wazuh-manager/certs/`), remove the line of step 5, and
   start the manager: it is as before.

7. If you placed the CA key at step 2, remove it now:

   ```
   sudo rm -f /etc/wazuh-manager/ca/root-ca.key
   ```

8. Start the manager, and run the agent upgrade again:

   ```
   sudo systemctl start wazuh-manager
   sudo ./wazuh-migrate.sh import --upgrade-agents
   ```

Once the manager works, delete the copy of step 3 (`sudo rm -rf /root/wazuh-manager-certs.before-san`): it holds
private keys.

The agents trust the new certificate at once: it comes from the same CA. A Windows agent that already upgraded and
could not connect connects again by itself.

On a cluster, an agent that reaches a node through an address that is no node's own (a NAT rule, a public address, a
DNS name) counts as able to reach every node, so the tool looks for the address in every node's certificate. If you
added it to the node it leads to only, name that node with `--node-address NODE=ADDRESS` (NODE as the cluster lists
it), for example:

```
sudo ./wazuh-migrate.sh import --upgrade-agents --node-address worker-1=203.0.113.40
```

The agent's line says which node's certificate carries the address. If the address can lead to more than one node (a
load balancer), add it to the certificate of each of them instead.

## Agent upgrade packages

The agent upgrade packages of a published Wazuh 5.0.1 release come from packages.wazuh.com/production/5.x/wpk/, the
location the Wazuh 5.0.1 manager uses by default. You do not need to say anything. If you give that location with
`--packages`, or an `artifact_urls.yaml` that names it, the tool changes nothing and restarts no manager.

For a Wazuh 5.0.1 installed from development packages, give their location with `--packages`: a URL, or the
`artifact_urls.yaml` that Wazuh 5.0.1 was installed with. An `artifact_urls.yaml` in the current folder or in `/root` is
found by itself, already by the import, which sets it before the agents come in.

The location is kept. Later runs use it without `--packages`. Give `--packages` again to change it. The kept location
is said with where it came from: "read from the Wazuh 5.0.1 package list on an earlier run" or "given on an earlier run". The
same location written another way (with or without `https://`, with or without a trailing `/`, in capital letters) is
the same, and nothing is changed.

The tool writes the location as `<task-manager><wpk_repository>` in `/etc/wazuh-manager/wazuh-manager.conf` on every
Wazuh 5.0.1 manager node, and leaves it there: a published release from packages.wazuh.com needs none. Once every
agent is upgraded (or to stop using a development build, or a mirror that moved), remove that line on each manager
node and restart the manager there (`sudo systemctl restart wazuh-manager`). On the master, also delete the location
the tool keeps for its later runs, `/root/wazuh-migrate/import/fleet/packages-location`; otherwise the next
`--upgrade-agents` writes it again.

A development build (nightly or pre-release) keeps its agent upgrade packages in the `wpk/` folder next to its other
packages. When its `artifact_urls.yaml` lists `https://ADDRESS/nightly/5.0.1/yum/...`, they are in
`https://ADDRESS/nightly/5.0.1/wpk/`.

A nightly list sometimes comes out without them. The tool then stops before it changes anything and says so in plain
words ("the list you gave", for a list given with `--packages`). It gives that folder as the likely place, with the
command to use it. The folder is the one of the build, `nightly/5.0.1/`, also when the list has other files there,
such as the OVA under `vm/`.

### Your own copy of the packages

`--packages` also takes your own copy (a mirror) of the published packages, for agents that cannot reach
packages.wazuh.com. The location must have the same folders as packages.wazuh.com/production/5.x/wpk/, with a
`versions` file in each folder, whose lines start with the versions it holds (for example `v5.0.1`):

```
LOCATION/windows/wazuh_agent_v5.0.1_windows.wpk
LOCATION/macos/pkg/intel64/wazuh_agent_v5.0.1_macos_intel64.pkg.wpk
LOCATION/macos/pkg/arm64/wazuh_agent_v5.0.1_macos_arm64.pkg.wpk
LOCATION/linux/deb/amd64/wazuh_agent_v5.0.1_linux_amd64.deb.wpk
LOCATION/linux/deb/arm64/wazuh_agent_v5.0.1_linux_arm64.deb.wpk
LOCATION/linux/rpm/x86_64/wazuh_agent_v5.0.1_linux_x86_64.rpm.wpk
LOCATION/linux/rpm/aarch64/wazuh_agent_v5.0.1_linux_aarch64.rpm.wpk
```

Copy only the folders of the systems your agents run. The managers take every agent package from that location, the
4.14 step of an older agent included: for those agents, put the 4.14 packages of packages.wazuh.com/4.x/wpk/ in the
same folders, and their versions in the same `versions` files.

A run with no agent on Wazuh 4.x restarts no manager.
