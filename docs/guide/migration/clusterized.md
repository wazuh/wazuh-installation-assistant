# Distributed deployment

Migrate a distributed deployment (one or more Wazuh indexer nodes, a Wazuh manager cluster with a master node and worker
nodes, and a Wazuh dashboard) to Wazuh 5.0.1 with the migration tool. Read [Migration guide](./migration.md) first. The steps
are the ones of [All in one](./all-in-one.md), with these differences:

- Run every command on the cluster's **master**: the export on the 4.x master, and the import and `--upgrade-agents` on
  the Wazuh 5.0.1 master. On a worker, the tool refuses in one line and names the master.
- The tool reaches the other nodes over SSH from the master (see [SSH](#ssh)). It stops the Wazuh manager and Filebeat
  on every 4.x manager node, so no agent stays connected to 4.x.
- The Wazuh 5.0.1 worker nodes receive the agent keys and the groups from the master node. For a few seconds after the import,
  a worker node can log that an agent `is not registered`, until it receives the keys from the master node.

> [!NOTE]
> You need root user privileges to run all the commands described below. The examples put `sudo` in front.

## New hosts

1. **Get ready.** Read [Before you start](./before-you-start.md): get `wazuh-migrate.sh` on the 4.x master and on the
   Wazuh 5.0.1 master, and check it against its published checksum before you run it (see
   [Check the tool](./before-you-start.md#check-the-tool)). Before you run the export, set up SSH from the 4.x master to
   every other node of the 4.x deployment, the Wazuh indexer nodes and the Wazuh dashboard included, and record each
   node's host key on that master (when the dashboard runs on the master, record the master's own key too). Without
   it the export stops before it changes anything. Before the import, do the same on the Wazuh 5.0.1 master for its
   workers and its Wazuh indexer nodes (see [SSH](#ssh)).

2. **Install Wazuh 5.0.1 on the new hosts.** Follow [Clusterized](../installation-assistant-deployments/clusterized.md). If the
   agents will reach the Wazuh manager nodes through a load balancer or a DNS name, add it with `-as|--agent-san` when
   you run `-g`, so it is in the certificate of every Wazuh manager node. Do not point any agent to the new hosts yet.

3. **Export, on the 4.x master.**

    ```bash
    sudo ./wazuh-migrate.sh export
    ```

    It shows the node list, asks once for the SSH access to the other nodes, stops `wazuh-manager` and `filebeat` on
    every manager, and writes one file. Its last lines name each stopped manager with its address, and give the copy
    and import commands with your file's name and your user filled in.

4. **Copy the file to the Wazuh 5.0.1 master** and **import there**, in the folder where you put `wazuh-migrate.sh` (the
   import finds the file in your home). For example, as
   the user `ubuntu` on the 4.x master (only `NEW-HOST`, the address of the Wazuh 5.0.1 master, is left to fill in):

    ```bash
    scp /home/ubuntu/wazuh-export-master-4-20261130-102355.tar.gz.gpg ubuntu@NEW-HOST:
    ```

    Then, on the Wazuh 5.0.1 master:

    ```bash
    sudo ./wazuh-migrate.sh import wazuh-export-master-4-20261130-102355.tar.gz.gpg
    ```

    Delete both copies of the file once the migration is checked.

    It asks the passphrase and, once, the SSH access to the Wazuh 5.0.1 workers and one indexer node.

    That indexer node is the first `<host>` of `<indexer><hosts>` in `/etc/wazuh-manager/wazuh-manager.conf` on the
    Wazuh 5.0.1 master. The import reads that node's admin certificate and password over SSH, and loads the indexer
    users, the old alerts and the archives through it, so it must be up for the whole import. It does not use another
    node in its place. If that node is down, the steps that need it stop, and nothing is lost: start it
    (`sudo systemctl start wazuh-indexer` on that node), wait until it answers, and run the same command again.

5. **Point the agents to the new hosts.** Move the DNS name or the load balancer the agents use: they reconnect by
   themselves, without a restart. A load balancer (or a proxy or firewall in front of the managers) forwards `1514`,
   `1515` and `1517` to the Wazuh manager 5.0.1 nodes: the agents upgraded to Wazuh 5.0.1 use `1517`. Editing `<client><server><address>` in the `ossec.conf` of each agent works too, but
   the agent restart it needs drops the events the agent kept. Either way, each agent reloads its settings once on its
   first connection, and can lose the events it kept then (see
   [The agents come in last](./import.md#the-agents-come-in-last)). The file, the line and the restart on Linux,
   Windows and macOS are in [Pointing the Wazuh agents to Wazuh 5.0](./upgrade-agents.md#pointing-the-wazuh-agents-to-wazuh-50).

6. **Upgrade the agents** on the Wazuh 5.0.1 master, once they show as connected: `sudo ./wazuh-migrate.sh import --upgrade-agents`.
   It upgrades the agents of every manager. Agents that reach Wazuh 5.0.1 at the same address as on 4.x need nothing
   more. So do agents behind a load balancer whose address the Wazuh 5.0.1 certificate carries, or that other agents
   already came back through: some can still be reconnecting when the import ends, and the import says there is nothing
   to change on them. Wait until they show as connected. An agent whose manager address you changed (by name or IP address) needs `--agents-moved` with its ID: the
   tool cannot see the change. For example: `sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 002,003`.

7. **Do what the "To do later" list says.** See [After the migration](./all-in-one.md#after-the-migration).

To roll back, stop the Wazuh manager 5.0.1 nodes, start the 4.x ones again with
`sudo systemctl enable --now wazuh-manager filebeat`, master first, and point the agents back to them. This works only for
agents that still run 4.x. Stopping the Wazuh manager 5.0.1 nodes drops the events they received in their last seconds
(Wazuh 5.0.1 does not keep its queues on disk). When you no longer need the 4.x deployment, remove it with `bash wazuh-install.sh -u` on
every 4.x node.

## Same hosts

On the same hosts, 4.x is removed from every node before Wazuh 5.0.1 is installed. Check the costs of this path in
[All in one](./all-in-one.md#same-host): downtime, no simple rollback, an operating system that Wazuh 5.0.1 supports on every
node, and the export file as the only copy of the 4.x data.

1. **Get ready and back up**, as for new hosts: SSH from the 4.x master to every other node, the Wazuh indexer nodes
   and the Wazuh dashboard included, with each host key recorded, before you run the export (see [SSH](#ssh)).
2. **Export, on the 4.x master, as the very last step before the removal**, and copy the file, the passphrase and
   `wazuh-install-files.tar` off the hosts. Step 3 removes 4.x from every node, so before it copy off the hosts too:
   - the backup of every node: the 4.x backup guide keeps it on each node, in `/root/wazuh_files_backup/` (the
     indexer snapshot and certificates on the Wazuh indexer nodes, the settings on the Wazuh dashboard node, its own
     files on each Wazuh manager node);
   - the `<localfile>` blocks with a `<command>` in `/var/ossec/etc/ossec.conf` of every Wazuh manager node (see
     [Monitoring the Wazuh manager host](./agent-000.md)).
3. **Remove 4.x** from every node with the 4.x installation assistant: `bash wazuh-install.sh -u`. If you no longer have
   `wazuh-install.sh`, download it again with `curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh`.
4. **Install Wazuh 5.0.1.** Follow [Clusterized](../installation-assistant-deployments/clusterized.md), with a new Wazuh 5.0.1
   `config.yml`.
5. **Import, on the Wazuh 5.0.1 master.** Copy the file back to your home on the master if you moved it. Then, in the
   folder where you put `wazuh-migrate.sh` (for example `/root`), run the command the export printed: the import finds
   the file in your home.
6. **Open `1517/tcp` on every Wazuh manager node**, once the import is done, as [Before you start](./before-you-start.md)
   says. The host firewall of Wazuh 4.x stays, and it opens only the 4.x ports; the agents upgraded to Wazuh 5.0.1 connect
   on `1517`. A load balancer in front of the managers forwards it too.
7. **Upgrade the agents** and **do what the "To do later" list says**, as for new hosts.

## The nodes

- **Export.** It reads the cluster's managers from the 4.x Server API, and the indexer and dashboard nodes from the
  `config.yml` inside `wazuh-install-files.tar`. Without that file or its `config.yml` (a cluster deployed with Ansible,
  for example), it takes the indexers the master's Filebeat sends to, and asks for the dashboard's address before it
  stops anything. To give it without the question, put `DASHBOARD4_URL` after `sudo` (a variable set before `sudo` does
  not reach the tool):

  ```
  sudo DASHBOARD4_URL=https://ADDRESS ./wazuh-migrate.sh export
  ```

  The export checks that this dashboard answers before it stops Wazuh 4.x, as on an all-in-one.

- **Import.** It reads the Wazuh 5.0.1 managers from the Wazuh 5.0.1 Server API, and the indexers from the master's `<indexer><hosts>`.
  It finds the Wazuh 5.0.1 dashboard in the Wazuh 5.0.1 installation files on the master (`/root/wazuh-install-files.tar`, its
  `config.yml`), where the 4.x one was, on the master, or on another node of the cluster. When none of them answers as
  a dashboard, it uses the dashboard its own node list names (those installation files, or an earlier run of this
  import). Only when nothing names one (a dashboard on a host of its own, deployed with Ansible for example) does it
  ask for its address, once, and load your dashboards in the same run. To give it without the question, put
  `DASHBOARD5_URL` after `sudo` (a variable set before `sudo` does not reach the tool):

  ```
  sudo DASHBOARD5_URL=https://ADDRESS ./wazuh-migrate.sh import FILE
  ```

  The address is kept for the next runs.

Both show the node list before they start.

## SSH

At a terminal, the tool asks once for the SSH user, private key and port this master uses to reach the other nodes,
also when its output goes to a pipe or a file (`| tee`). With `--no-prompt`, or with no terminal at all (cron, a CI
job, `ssh` without `-t`), it stops with exit code 3 and names the `ssh-access` entry to fill in (see
[Troubleshooting](troubleshooting.md#without-a-terminal)). The user is root, or a user who can use sudo without a
password. It tries the answer on every node at once:

- a key that a node refuses is asked again right away,
- a node that cannot be reached stops the run, with one line naming it,
- a node whose host key root has not recorded, or whose host key changed, stops the run before anything is stopped or
  copied (see below).

The tool connects only to a node whose SSH host key root on this master has already recorded (in
`/root/.ssh/known_hosts`), for the address the node list shows and the SSH port you answer. It never records, removes or
replaces a key itself. Record each node's key once, on the master, before the export (on the 4.x master) and before
the import (on the Wazuh 5.0.1 master), with the same user, key, port and address the tool uses:

```bash
sudo ssh -p PORT -i KEY USER@ADDRESS true
```

The first time, `ssh` shows the node's key fingerprint and asks whether to continue connecting. On that node, run the
command below and check that the fingerprint is the same. Only then answer `yes`:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

When the Wazuh indexer or the Wazuh dashboard runs on the master, the tool reaches the master too, by the address the
node list shows for it, and asks for its key like any other node's: record the master's own address the same way, on
the master itself.

When a key is missing, the run stops, names each node and gives this command for each one. When a node's key is not the
one recorded (it changed), the run stops and says so. Find out why before you replace the key: a node installed again
has a new key, but so does another machine answering for that address.

The answer is kept in the decisions file for the next runs. At export the tool reaches every node: the 4.x workers, the
Wazuh indexer nodes and the Wazuh dashboard (the master itself when the dashboard runs there). At import it reaches the
Wazuh 5.0.1 workers and one Wazuh indexer node; record the key of every indexer node, so any of them can be that one.

Each command it runs on a 4.x node goes through `sudo` (unless the user is root). So Wazuh 4.x on that node raises its
usual "successful sudo to ROOT" alert for each one. That is the export, not an intrusion.

## What each node gives

**Export:**

- It checks that every node runs a Wazuh 4.14.x.
- It reads each worker's own settings over SSH.
- It reads the agents, users, rules, alerts, archives and dashboards through the master and the APIs.
- For the users, the old alerts and the archives, it takes the indexer's admin certificate and its CA from
  `wazuh-install-files.tar` (without that file, from an indexer node over SSH). It checks the indexer node's
  certificate before it sends the indexer's admin password, and stops if the deployment's CA did not sign it: the CA in
  `wazuh-install-files.tar`, or without that file, the master's Filebeat CA and then the one taken from the node. The
  certificate and the CA are kept in a private folder for the run, then deleted.
- It writes nothing on any node.
- Before it copies, it stops and disables `wazuh-manager` and `filebeat` on every manager, and leaves them so. The
  last lines name the managers with their addresses, the master as "this machine". To start them again, see
  [Export again before you switch Wazuh 4.x off](export-again.md).
- An export of a cluster that an earlier export stopped uses the node list that export kept.

**Import:**

- It loads the agents, users, rules, alerts, archives and dashboards through the Wazuh 5.0.1 APIs, from the master.
- It reads the indexer's admin certificate and password from an indexer node. They are kept in a private folder for
  the run, then deleted.
- It converts **each manager's settings against the files Wazuh 5.0.1 installed on that manager**.
- It checks every converted file against the others (one cluster name and key, one master, the master's address on
  every node) before it applies any.
- Then it applies the master's settings and, over SSH, each worker's. The tool is copied to a work folder on the
  worker for this, and removed at the end.
- A manager that does not start with its new settings gets its installed files back.

## Different clusters

The 4.x and Wazuh 5.0.1 clusters may have other names, other addresses and another number of workers.

- The Wazuh 5.0.1 install keeps its own `<cluster>` section on every node.
- The master gets the 4.x master's settings, and the workers get the 4.x workers' settings, in order.
- When the numbers of workers differ, the tool decides when it can (one 4.x worker, or 4.x workers with the same
  settings). Otherwise it asks which settings go to each Wazuh 5.0.1 worker.
- Questions that a worker shares with the master (the same 4.x settings) are asked once.

## All-in-one and cluster

- An all-in-one export into a Wazuh 5.0.1 cluster: every manager gets the all-in-one's settings.
- A cluster export into a Wazuh 5.0.1 all-in-one: it gets the master's settings. The workers' settings do not carry, and the
  import says so.

## Agents

The agents show as disconnected until they reach the Wazuh 5.0.1 cluster. Point the addresses they use to its managers; the
import lists them. `--upgrade-agents` on the Wazuh 5.0.1 master upgrades the agents of every manager.
