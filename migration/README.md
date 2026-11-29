# Wazuh 4.x to 5.x migration tool: export and import

This tool carries a Wazuh 4.14.x deployment installed with packages (an all-in-one, or a cluster: managers, indexer
nodes and a dashboard on several machines) to a Wazuh 5.x deployment, in two steps:

- **export**, on the Wazuh 4.x all-in-one or on the **master** of the 4.x cluster, while Wazuh 4.x keeps running.
  Nothing on any 4.x machine changes. It writes everything Wazuh 5.x needs (or only the parts you name) into **one
  encrypted file**.
- **import**, on the Wazuh 5.x all-in-one or on the **master** of the 5.x cluster, once you have installed Wazuh 5.x
  your own way. It loads the file.

You decide how to get Wazuh 5.x: new machines, or the same machine after removing Wazuh 4.x. The tool installs and
removes nothing.

## Status

Work in progress. The tool is being tested in lab deployments and is **not ready for production use**. The cluster
mode has run on test machines only so far.

## Supported versions

- Supported: Wazuh 4.14.0 to 4.14.11. Each was tested on 2026-11-27: the export on every release, the import from
  4.14.0, 4.14.5 and 4.14.11. On an older Wazuh 4.x, upgrade to 4.14.11 first. Any other version is refused in one line
  before anything is copied.
- The tool knows what each of these releases installs by itself, so only your own changes are carried.
- Import: Wazuh 5.x, installed and running.
- An all-in-one export can be imported into a 5.x cluster, and a cluster export into a 5.x all-in-one (see
  [Clusters](#clusters)).

## What is carried

Every part is carried by default; `--only` takes a comma-separated list of them.

| Part | What it carries | What the import does |
| - | - | - |
| `agents` | agent IDs, names, keys, groups and group settings | registers them with the same IDs and keys, so they connect to 5.x without enrolling again |
| `users` | Server API users and roles; indexer users, roles and role mappings | recreates them |
| `settings` | the 4.x manager configuration | converts it to 5.x and says what 5.x has no place for |
| `ruleset` | your own rules, decoders and lists (not the stock ones) | converts them with the ruleset tool, checks them against your old alerts on the installed 5.x, then activates them |
| `dashboards` | your own dashboards, visualizations and saved searches | loads them, reading your old alerts |
| `alerts` | the 4.x alert indices and how long 4.x kept them | loads them and keeps them as long |
| `archives` | the 4.x archive indices, when 4.x has them | loads them unchanged and keeps them as long; makes the index pattern `wazuh-legacy-4x-archives-*` to read them in Discover. Wazuh 5.x has no setting to keep a copy of every new event, so new events are not archived (the import says so when 4.x did) |

Not carried: each agent's own state (software and hardware inventory, file integrity baselines, SCA results). The
agents send it again to Wazuh 5.x.

## How to run it

The tool is one file, `wazuh-migrate.sh`. Build it from this repository with `bash builder.sh -m` (it writes
`wazuh-migrate.sh` at the repository root), or take it from a release. Run it as root.

```
./wazuh-migrate.sh --version      # the tool fingerprint and the ruleset tool commit it needs
./wazuh-migrate.sh --self-test    # checks the file (checksum, fingerprint, syntax); changes nothing
```

### 1. Export, on Wazuh 4.x

```
./wazuh-migrate.sh export                       # every part
./wazuh-migrate.sh export --only agents,alerts  # some parts
./wazuh-migrate.sh export -o /var/backups/wazuh-export.tar.gz.gpg
```

It asks for a passphrase (twice), copies each part while Wazuh 4.x keeps serving your agents, and ends with what was
carried, what was not and why, and the file with its size. By default the file is written to `/root`, named after the
machine and the time.

The export needs the `wazuh-install-files.tar` the Wazuh 4.x installation assistant wrote (it holds the admin
passwords): it looks in the current folder and in `/root`, and asks where it is when it cannot find it.

### 2. Install Wazuh 5.x

Install Wazuh 5.x the way you choose.

**On the same machine** (export, remove Wazuh 4.x, install Wazuh 5.x, import), the file is your only copy of the 4.x
data once 4.x is gone:

- **Make the export the very last step before the removal.** Alerts and events Wazuh 4.x writes after the export are
  not in the file, and on the same machine they are lost. The export copies a running 4.x and says on its last lines
  from what time on alerts are not in the file. For the fewest losses, stop Filebeat first (`systemctl stop filebeat`): no
  new alert reaches the indexer, and the manager, the indexer and the dashboard keep running for the export.
- **Copy the file off the machine** before removing 4.x. It belongs to root and only root can read it, so a plain
  `scp user@host:/root/...` as a normal user fails. On the machine: `sudo install -m 600 -o <your user> /root/wazuh-export-*.gpg ~<your user>/`,
  copy it with `scp`, then delete that copy on the machine. Copy it back the same way before the import.
- **Keep the passphrase off the machine too**, and away from the file.
- **Keep a copy of `wazuh-install-files.tar`** (or run the 5.x installation somewhere else than `/root`): the Wazuh 5.x
  installation assistant's `-a` deletes any `wazuh-install-files.tar` in the folder it runs in, the 4.x one included.
  The import does not need it, but it holds the 4.x passwords and certificates if you have to go back.
- **Import before the agents can reach Wazuh 5.x** if you can (for example, before you open its ports 1514 and 1515 to
  them): 4.x agents that reach a Wazuh 5.x without their registration try to enrol again, and only the 5.x enrollment
  password stops them. Agents that enrolled anyway get new IDs; the import says which IDs another agent took.

The file survives the removal of Wazuh 4.x (the export never writes it where the removal or a reboot deletes files).

### 3. Import, on Wazuh 5.x

```
./wazuh-migrate.sh import wazuh-export-<machine>-<time>.tar.gz.gpg
./wazuh-migrate.sh import FILE --only alerts,dashboards
```

It asks the passphrase, checks the file, then asks, one at a time and in plain words, what only you can decide: a 4.x
setting 5.x cannot use as it is, how a custom rule maps to 5.x, the ruleset tool's review. It proposes an answer for
each, and Enter takes it. A question with only one possible answer is not asked: the tool applies it and says so. Then
it loads each part and ends with what was loaded, what was not and why, and where to look in the Wazuh 5.x dashboard.
Ctrl-C at the first questions changes nothing; at a later question (whether to switch your rules on, for example) what
is loaded stays and only those answers are not saved: one line says which (rules loaded and checked but not switched on
are said as such) and gives the command to go on.

Your agents still connect to the address they used for Wazuh 4.x: point that address (or its DNS name) to the Wazuh 5.x
machine, or change the manager address on the agents. Until they are upgraded they keep working as Wazuh 4.x agents.

**Agents that reach the manager by a name.** If your agents use a name (for example `manager.example.com`) and you
point that name to the Wazuh 5.x machine, they connect, but their upgrade to 5.x works only through an address in the
Wazuh 5.x certificate (what agents check to trust the manager). The way that works on an installed Wazuh 5.x: change
each such agent's manager address (`<client><server><address>` in its `ossec.conf`) to the Wazuh 5.x manager's IP
address, restart the agent, then run `--upgrade-agents --agents-moved ID` with the IDs of the agents you changed
(step 4). The other way is only at install time:
put the name in the `config.yml` of the Wazuh 5.x installation files before you install Wazuh 5.x. Changing the
certificate of a Wazuh 5.x that is already installed is not covered here. `--upgrade-agents` says, per agent, when it
still uses a name the certificate does not carry.

The import needs the ruleset migration tool (`rmig`, `tools/ruleset-migration` in the `wazuh/intelligence-data`
repository, at the commit `src/manifest/builds.json` names) to load your own rules; it asks for its folder when it cannot
find it.

### 4. Upgrade the agents

Once your agents show as connected to Wazuh 5.x:

```
./wazuh-migrate.sh import --upgrade-agents
./wazuh-migrate.sh import --upgrade-agents --packages https://ADDRESS/wpk/    # a Wazuh 5.x that is not a published release
```

Agents connected to Wazuh 5.x from a new IP address need nothing more: the tool sees they are connected. An agent that
used a name on Wazuh 4.x (see "Agents that reach the manager by a name" in step 3) is never asked on a guess: Wazuh 5.x
cannot see which address a Wazuh 4.x agent uses now, and an agent asked while it still uses the name fails about 15
minutes later (a Windows agent installs Wazuh 5.x and then cannot connect). Its line says what to do: change its
manager address to the manager's IP address, then run again with `--agents-moved` and its ID, for example
`--agents-moved 003,005`: only the agents you name are asked. A later export, taken after the agents moved, knows no
address for them; the import keeps the ones the earlier file had.

It upgrades them in waves and reports each one: upgraded, failed (with why), or still on 4.x and why (not connected,
for example), and ends with how many were upgraded. When none was, or one failed, it says so and exits with code 1. An
agent that failed keeps working as a Wazuh 4.x agent. Run it again later for the agents that were not connected.
A Wazuh 4.x agent gets its upgrade when it next checks in with the manager (every 15 minutes by default), so a run can
wait that long for an agent; the screen says so on each line, and the time this run stops waiting at the latest (six
hours after it starts; in UTC, as the screen's times, with the day when it is not today). The count on each line is the
same as on the last line: every agent, those an earlier run upgraded included, and not those that never connected. An
agent that fails is said when it fails, with why (the agent's own upgrade log, `/var/ossec/logs/upgrade.log`, has
the details). While it waits, an import refuses to start and says the agent upgrade
is running. Ctrl-C stops it: agents already upgraded stay on 5.x, agents not asked yet keep working as Wazuh 4.x agents,
an agent already asked may still upgrade in the next minutes, and the same command goes on later. On a cluster, every 5.x
manager is set to the package location (over SSH). Setting it restarts each manager once (the screen says so); connected
agents reconnect within seconds. The wait names the agents of a later wave too ("waiting for 002, 004, then 003").

A later import with nothing changed restarts no manager, also after `--upgrade-agents`: the group files the upgrade set
for Wazuh 5.x agents stay as they are while the Wazuh 4.x file is the same. When an import does restart a manager, its last lines say
the agents it cut off a moment ago are reconnecting by themselves (nothing to point anywhere).

A run that upgrades nothing says so: an agent an earlier run upgraded is "already on Wazuh 5.x", and the last line says
how many an earlier run did (or that all were already on Wazuh 5.x). A failed agent's line ends with what to do next
(most often: change its manager address, then run again with `--agents-moved` and its ID).

#### Agent upgrade packages

The agent upgrade packages of a published Wazuh 5.x release come from packages.wazuh.com. For a Wazuh 5.x installed
from development packages, give their location with `--packages`: a URL, or the `artifact_urls.yaml` Wazuh 5.x was
installed with (an `artifact_urls.yaml` in the current folder or in `/root` is found by itself). The location is kept:
later runs use it without `--packages` (give `--packages` again to change it).

A development build (nightly or pre-release) keeps its agent upgrade packages in the `wpk/` folder next to its other
packages: when its `artifact_urls.yaml` lists `https://ADDRESS/nightly/5.0.0/yum/...`, they are in
`https://ADDRESS/nightly/5.0.0/wpk/`. A nightly list sometimes comes out without them: the tool then stops before
changing anything, says so in plain words and gives that folder as the likely place, with the command to use it.

### Clusters

Run every command on the cluster's **master** (the export on the 4.x master, the import and `--upgrade-agents` on the
5.x master). On a worker the tool refuses in one line and names the master.

- **The nodes.** The export reads the cluster's managers from the 4.x Server API and the indexer and dashboard nodes
  from the `config.yml` inside `wazuh-install-files.tar` (without one: the indexers the master's Filebeat sends to; the
  dashboard's address then comes from `DASHBOARD4_URL=https://ADDRESS`). The import reads the 5.x managers from the 5.x
  Server API and the indexers from the master's `<indexer><hosts>`; it finds the 5.x dashboard in the 5.x installation
  files on the master (`/root/wazuh-install-files.tar`, its `config.yml`), where the 4.x one was or on the master, else
  `DASHBOARD5_URL=https://ADDRESS` (kept for the next runs). Both show the node list before they start.
- **SSH.** The tool asks once for the SSH user, private key and port this master uses to reach the other nodes (root,
  or a user with sudo without a password) and tries it on every node at once: a key a node refuses is asked again
  right away, and a node that cannot be reached stops the run with one line naming it. The answer is kept in the
  decisions file for the next runs. At export it reaches every node; at import the 5.x workers and one indexer node.
  Each command it runs on a 4.x node goes through `sudo` (unless the user is root), so Wazuh 4.x on that node raises
  its usual "successful sudo to ROOT" alert for each one: that is the export, not an intrusion.
- **What each node gives.** The export checks that every node runs a Wazuh 4.14.x, reads each worker's own settings
  over SSH, and reads the agents, users, rules, alerts, archives and dashboards through the master and the APIs; it
  writes nothing on any node. The import loads the agents, users, rules, alerts, archives and dashboards through the
  5.x APIs from the master, reads the indexer's admin certificate and password from an indexer node (kept in a private
  folder for the run, then deleted), and converts **each manager's settings against the files Wazuh 5.x installed on
  that manager**. Every converted file is checked against the others (one cluster name and key, one master, the
  master's address on every node) before any is applied; then the master's are applied and, over SSH, each worker's
  (the tool is copied to a work folder on the worker for this and removed at the end). A manager that does not start
  on its new settings gets its installed files back.
- **Different clusters.** The 4.x and 5.x clusters may have other names, addresses and numbers of workers. The 5.x
  install keeps its own `<cluster>` section on every node. The master gets the 4.x master's settings and the workers
  the 4.x workers' in order; when the numbers differ, the tool decides when it can (one 4.x worker, or 4.x workers with
  the same settings) and otherwise asks which settings go to each 5.x worker. Questions a worker shares with the master
  (the same 4.x settings) are asked once.
- **All-in-one and cluster.** An all-in-one export into a 5.x cluster: every manager gets the all-in-one's settings.
  A cluster export into a 5.x all-in-one: it gets the master's settings; the workers' settings do not carry, and the
  import says so.
- **Agents.** They show as disconnected until they reach the 5.x cluster: point the addresses they use to its managers
  (the import lists them). `--upgrade-agents` on the 5.x master upgrades the agents of every manager.

### Exporting again before switching 4.x off (new machines)

When Wazuh 5.x runs on other machines, Wazuh 4.x keeps receiving alerts while you install and import. Just before you
switch Wazuh 4.x off, run the export again and import the new file: the import adds the alerts written in between and
any new agent, and duplicates nothing. Parts that did not change since the first import are not loaded again, and
the answers you gave the first time still stand: your rules, when they did not change, are left as they are (when
they did, the rules already switched on are updated in place); a manager whose settings did not change is not touched
and not restarted, and agents, their group files (compared by content) and Server API users that did not change are not
written again (no manager restart). When
a part does need a restart (new agents, changed users), its line on the screen says so: connected agents reconnect
within seconds. On the same machine there is no "later": the one
export is the last step before the removal (see step 2).

### Old alerts and their retention

The import keeps the old alerts as long as Wazuh 4.x kept them, counted from the newest day of each month, and says
on its last lines when the oldest month is deleted. A month already older than that is not loaded, and the import says
so with how many alerts it left out. To load them, run the same import again with a longer time:
`--alerts-retention 400d` (`--archives-retention` for the archives). The time you give applies to every old month on
Wazuh 5.x, the ones loaded before included, and later imports keep it without the option; to go back to the Wazuh 4.x
time, give it again (for example `--alerts-retention 90d`). Alerts already loaded are not loaded twice. When Wazuh 4.x
deleted none (no retention policy, common for archives), Wazuh 5.x keeps them 365 days and the import says so: give a
longer time to keep them longer. A month someone put under a retention rule of their own on Wazuh 5.x keeps it: the
import says so in one line and does not change it.

The Wazuh 5.x indexer applies a new time to the months loaded before at its own next check of each month (about every
5 minutes), also when that check has not come yet for a month the import before just loaded: the import says how many
months get it "within a few minutes". When the oldest month is deleted within a week, the import says so on a line of
its own, with the option that keeps it longer.

## The passphrase

The archives part holds whatever Wazuh 4.x recorded, which can include passwords someone typed on a monitored command
line: keep the export file as safe as the 4.x machine itself.

The file holds your agents' keys and password hashes, so it is encrypted (gpg, AES-256, with an integrity check: a
changed or incomplete file is refused). Choose a passphrase of at least 12 characters (a few words work well) and keep
it: the file cannot be opened without it.

The passphrase is never written to disk, to a log, to the command line or to the environment. For unattended runs,
`--passphrase-file FILE` reads it from the first line of a file that must belong to the user running the tool (root) and
must not be readable by anyone else (`chmod 600`); any other file is refused.

Nothing unencrypted that holds a secret stays on disk after an export or an import, whether it finished or failed: the
copy the file is made from, and the file's decrypted content at import, are overwritten with zeros (written to disk
file by file) and deleted, and the tool's folder is searched for every secret value afterwards. The copies the import keeps of the files Wazuh 5.x installed
(`/root/wazuh-migrate/import/settings-installed/`, the base of later imports) hold no secret: the cluster key in them is
masked and read again from the running manager when they are used. The copies it keeps to go back
(`*.pre-migration`, root only) are named on the import's last lines.

## Without a terminal

Without a terminal (a script, a pipe) or with `--no-prompt`, the import stops with exit code 3 at the questions,
prints each one with what its answer needs, and names the decisions file (JSON) to answer them in
(`/root/wazuh-migrate/import/decisions.json`, or `--decisions FILE`). The export does the same for what it asks (where
the install files are, a cluster's SSH access), in `/root/wazuh-migrate/export-decisions.json`. Run the same command again after answering: it
goes on from there. Both ways write the same answers into the same file.

## The screen and the logs

The screen shows what the tool is doing in plain words, each line with its time: one line per part when it ends
("Old alerts copied (2 min 10 s)"), the progress of long copies and loads ("Loading your old alerts: 40 %"), and a line
after about 20 seconds without one while a step runs (the agent upgrade's wait: a line a minute, with what it waits
for). A part an earlier run of the same file loaded is listed apart ("Loaded by an earlier run of this file"). The
reports a person reads are in `/root/wazuh-migrate/import/reports/`: `settings-report.md` (one row per section where the
words are the same; a setting the tool decided by itself is never said as "as you chose") and `ruleset-report.md` (what
happened to your rules, in plain words, naming the rules to set up by hand and those you left out; the questions and their "Details:" point to it; the ruleset tool's own report,
for someone who knows Wazuh 5.x: `ruleset-report-full.md`). When a run stops, the screen says in plain words what happened and
what to do; it proposes running the same command again only when that can help. Its "Loaded from this file" line
counts only what this file put in. Its first line names the log file (`logs/run-NN.log` under
`/root/wazuh-migrate`), which holds every detail, the questions and the answers typed included. `--verbose` prints
everything on the screen.

## Exit codes

| Code | Meaning |
| - | - |
| 0 | Done. |
| 2 | Refused before anything was changed (the line says why: the version, the file, the passphrase, the place). |
| 3 | A question is open (without a terminal), or you chose to stop at one: answer it, then run the same command again. |
| 4 | The import stopped part-way: the screen says which parts are loaded and which are not yet. Run the same command again (after fixing what the screen says, when it names a cause): what is loaded is not loaded again. |
| 130 | Stopped with Ctrl-C: the screen says "Stopping" at once, then what is loaded and the command to go on (with the file as you gave it). Run it: it goes on, and what is loaded is not loaded again. |
| 1 | A step failed before anything was loaded (or the export failed: nothing on 4.x changes either way): the screen says which, its last lines and where its log is. `import --upgrade-agents` also exits 1 when no agent was upgraded. |

## Requirements

- On both machines: bash, Python 3.8 or later (standard library only) and gpg (installed by default on Ubuntu 22.04 and
  24.04, RHEL 9 and Amazon Linux 2023). On a cluster's master, ssh (OpenSSH 7.6 or later); on the other nodes, bash and
  base64, and Python 3 on the 5.x workers (the one Wazuh 5.x bundles is used when there is none).
- On the 4.x machine: free disk space for the copy of the old alerts and archives, and for the file.
- The identity tool `wazuh-migrate-identity.py` from Wazuh 5.0 (`tools/migration` in `wazuh/wazuh`): `wazuh-migrate.sh`
  carries it, at the commit `src/manifest/builds.json` pins.
- The ruleset migration tool `rmig` at commit `7976ef5422cdf677b702bf774645b0f6f4be9218` for the `ruleset` part of the import (private repository
  today, so it is not inside `wazuh-migrate.sh`).

## Unit tests

From the repository root:

```
bash migration/tests/run_tests.sh
```

The tests need bash, Python 3.8 or later and gpg, run without root and without network access, and stub every system
command the tool would call. `migration/tests/test_b1_export_import.py` runs the export and the import on a fake 4.x
and a fake 5.x machine, `migration/tests/test_b2_cluster.py` on a fake 4.x and 5.x cluster (ssh stands in). The output is kept in `migration/tests/OUTPUT.txt`.
