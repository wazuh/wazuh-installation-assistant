# Before you start

Read this page before the export. It lists what each machine needs, how to get the tool, and the choices to make first.
Check first that the tool covers your deployment: see [Deployment types](./deployments.md).

## How your agents will reach Wazuh 5.0.1

Your agents send to the manager address in their own `ossec.conf`. Wazuh 4.x cannot change it from the manager (the
shared `agent.conf` only takes `force_reconnect_interval` in `<client>`), so this step is yours. Choose one now:

- **The same machine.** Nothing to do: the address stays.
- **A new machine, keeping the address the agents use.** Move the DNS name, the Elastic IP, the NAT rule or the load
  balancer target to the new machine after the import. Nothing changes on the agents.
- **A new machine with a new address.** Each agent's `ossec.conf` is changed and the agent restarted, by hand or with
  your own tools. See [Pointing the Wazuh agents to Wazuh 5.0](upgrade-agents.md#pointing-the-wazuh-agents-to-wazuh-50).

## Requirements

The versions: any Wazuh 4.14.x on the Wazuh 4.x machine (tested on 4.14.0 to 4.14.11), and Wazuh 5.0.1 on the new one.
The tool migrates to Wazuh 5.0.1 only. See [Supported versions](migration.md#supported-versions).

On the Wazuh 4.x machine and on the Wazuh 5.0.1 machine:

- bash, Python 3.8 or later (its standard library is enough) and gpg. Ubuntu 22.04 and 24.04, Red Hat Enterprise
  Linux 9 and Amazon Linux 2023 have them by default. Where `python3` is older, the tool uses a `python3.8` to
  `python3.13` it finds, or the Python the Wazuh manager includes (Wazuh 4.14: Python 3.10), so the export works with
  nothing to install. If it finds none, it stops before it changes anything. Install one, then run the same command:
  - Red Hat Enterprise Linux 8, Rocky Linux 8 or AlmaLinux 8 (`python3` is 3.6): `sudo dnf install python39`
  - Amazon Linux 2 (`python3` is 3.7): `sudo amazon-linux-extras install python3.8`
  - CentOS 7 (`python3` is 3.6): there is no package of a newer Python; the tool uses the Wazuh 4.x manager's own.
- Root access. Every command of the tool runs as root.

On the Wazuh 4.x machine:

- Free disk space for the copy of the old alerts and archives, and for the file the export writes.
- The file `wazuh-install-files.tar` that the Wazuh 4.x installation assistant wrote. It holds the admin passwords.
  The export looks for it in the current folder and in `/root`. Without it (Wazuh 4.x installed another way, with
  Ansible for example), the export reads the passwords where it can and asks, at the terminal, only for the ones it
  cannot read. See [The installation files](./export.md#the-installation-files).

On a cluster, also:

- On the master: ssh (OpenSSH 7.6 or later), and an SSH user and key that reach the other nodes (root, or a user who
  can use sudo without a password). Before the export, the 4.x master must reach every other node of the deployment
  this way, the Wazuh indexer nodes and the Wazuh dashboard included, and root on the master must have recorded each
  node's host key (see [Distributed deployment, SSH](./clusterized.md#ssh)). Before the import, the same on the Wazuh
  5.0.1 master for its workers and its Wazuh indexer nodes.
- On the other nodes: bash and base64. On the Wazuh 5.0.1 workers, Python 3.8 or later (when there is none, the tool
  uses the one Wazuh 5.0.1 includes).

The tool carries what else it needs inside its one file:

- The identity tool of Wazuh 5.0.1 (`wazuh-migrate-identity.py`, from `tools/migration` in `wazuh/wazuh`). It carries
  the agents. The file carries it at the commit its build manifest names (`migration/src/manifest/builds.json`).
- The ruleset migration tool (`rmig`). It converts your own rules, decoders and lists. The file carries the version
  its build manifest names. `./wazuh-migrate.sh --version` names its version and commit.

## The Wazuh 5.0.1 machines

- **Operating system and hardware.** The recommended operating systems for Wazuh 5.0.1 are Amazon Linux 2023, Ubuntu 24.04
  and 26.04, and Red Hat Enterprise Linux 9 and 10. An all-in-one host needs 8 GB of RAM, 4 CPU cores and 20 GB of
  free disk space. See [Requirements](../../ref/getting-started/requirements.md).
- **Disk for the old alerts and archives.** The import loads them into the Wazuh 5.0.1 indexer, every month of them
  when Wazuh 4.x deleted none. Add that room to the disk of the indexer nodes: before it loads anything, the import
  checks that three times the uncompressed size of the alerts it loads is free there, and the archives come on top.
- **Ports.** The 4.x agents connect on `1514/tcp`, and enroll on `1515/tcp`. The agents upgraded to Wazuh 5.0.1 connect and
  enroll on `1517/tcp`. Open the three ports to the agents on the Wazuh manager 5.0.1 nodes, once the import is done
  (see [Install Wazuh 5.0.1](./install-5x.md)). A load balancer, proxy or firewall in front of the Wazuh manager 5.0.1
  nodes must forward `1514`, `1515` and `1517` to them: without `1517`, the agents behind it are not upgraded.
- **Agent address.** Every 4.x agent connects to the address in `<client><server><address>` of its `ossec.conf`. The
  Wazuh manager 5.0.1 must be reachable at that address, or you change it on every agent. Once upgraded, a Wazuh 5.0.1 agent also
  checks that this address is in the certificate of the Wazuh manager. On an all-in-one host, the certificate has the
  addresses of the network interfaces of the host. On a cluster, it has the `ip` and `dns` values of each Wazuh manager
  node in `config.yml`. Add a DNS name, a public or NAT address, or a load balancer with `-as|--agent-san` when you
  install Wazuh 5.0.1. See [The address agents dial](../../ref/configuration/command-line-options.md#the-address-agents-dial)
  and [Agents that reach the manager by a name](./upgrade-agents.md#agents-that-reach-the-manager-by-a-name).
- **Backup.** Back up the 4.x deployment as described in the 4.x
  [Backup guide](https://documentation.wazuh.com/4.14/migration-guide/creating/wazuh-central-components.html). If the
  hosts are virtual machines, a snapshot of each one is the simplest rollback.

## The agents

The Wazuh 5.0.1 agent installs only over a Wazuh 4.14.x agent. `--upgrade-agents` takes an older agent (4.10 or 4.12,
for example) to 4.14 first when it finds the 4.14 package; otherwise upgrade it to 4.14 first (see
[Upgrading a Wazuh agent manually](upgrade-agents-by-hand.md#before-you-start-the-agent-must-run-414)). `--upgrade-agents`
upgrades Linux agents installed from `.deb` or `.rpm` packages, Windows agents, and macOS agents (Intel and Apple
silicon). Agents on other systems are upgraded by hand. See
[Which agents it upgrades](upgrade-agents.md#which-agents-it-upgrades).

## What is not carried

Some Wazuh 4.x features have no place in Wazuh 5.0.1, or work another way there. The import does not carry them, names
each one you used in its "To do later" list, and says what to do:

- email alerts and email reports;
- integrations (`<integration>`, such as Slack, PagerDuty or a custom webhook);
- active response (`<active-response>` and `<command>`);
- syslog output (`<syslog_output>`) and database output;
- the syslog listener (a `<remote>` that receives syslog) and a second agent listener (see
  [What the import cannot carry](import.md#what-the-import-cannot-carry));
- modules that ran on the manager, such as `aws-s3`, `docker-listener`, `osquery` or `command`: an agent runs them on
  Wazuh 5.0.1;
- what the manager watched on its own machine (see [Monitoring the Wazuh manager host](agent-000.md));
- a copy of every new event (`<logall>`, `<logall_json>`): Wazuh 5.0.1 keeps raw events instead, off by default and
  kept a short time; the import does not switch them on, and its To do list says how (the old archives are carried);
- each agent's own state (inventory, file integrity baselines, SCA results): the agents send it again;
- the dashboard's Advanced settings (Dashboards Management > Advanced settings, such as the time zone `dateFormat:tz`
  or `discover:sampleSize`): the export and the import name the ones you changed, to set them again;
- a rule of yours that uses first-time-seen fields (`<if_fts>`): Wazuh 5.0.1 keeps no first-time-seen state, so the
  ruleset tool does not translate it, and "To do later" points to the written steps to set it up by hand (the decoder
  that declares the fields, `<fts>`, and the other rules under it are migrated);
- a rule of yours that only matches the text of the log (`<match>` or `<regex>`) with no decoder (`<decoded_as>`) and
  no parent rule: nothing ties it to a log source on Wazuh 5.0.1, so "To do later" names it, to set it up by hand.

These are carried, but not quite as they were, and "To do later" does not name them:

- Server API users of your own lose the "run as" permission (`allow_run_as`): Wazuh 5.0.1 rebuilds its security
  database on the first start after the import and sets it to false for each of them. Set it again for each user who
  needs it, as the `wazuh` user: `PUT /security/users/<user ID>/run_as?allow_run_as=true` on the Server API.
- TSVB visualizations still read the index `wazuh-alerts-*` with the time field `timestamp`, which Wazuh 5.0.1 does not
  have, so they show nothing. Edit each one: in its panel options, set the index to `wazuh-findings-v5*-legacy-4x` and
  the time field to `@timestamp`.
- Each agent's registration date becomes the time of the import; its ID, name, key and groups do not change. To keep
  the Wazuh 4.x dates, note them from the agents list before the export.
- A field that holds a value on some days and an object on others, in the old alerts or archives of one month, is kept
  in the events and shown in Discover, but not searchable: one index cannot map it both ways. The report's archives
  line names each such field of the archives; for the old alerts, the run's log names them ("4.x daily indices
  disagree on"). Search those events by another field.

A rule of yours built on a rule Wazuh 4.x ships (with `<if_sid>`, for example) is left out by default; see
[Answer the questions yourself](import.md#answer-the-questions-yourself).

## Get the tool

The tool is one file, `wazuh-migrate.sh`. Get it in one of these ways:

- **Download it.** The file is published on packages.wazuh.com, and its checksum in another folder there. Download
  both, as your user, into `/root`:

  ```
  sudo curl -fsS -o /root/wazuh-migrate-5.0.1.sh https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-migrate-5.0.1.sh
  sudo curl -fsS -o /root/wazuh-migrate-5.0.1.sh.sha512 https://packages.wazuh.com/production/5.x/checksums/wazuh/5.0.1/wazuh-migrate-5.0.1.sh.sha512
  ```

  Keep the name `wazuh-migrate-5.0.1.sh` until you have checked the file against the checksum (see
  [Check the tool](#check-the-tool)). Do not run the file in any way before that, not even with `--version`.
- **Build it yourself** from this repository with `bash builder.sh -m`. It writes `wazuh-migrate.sh` at the
  repository root. See [Build the migration tool](../../dev/migration/build.md).

You need the same file on the Wazuh 4.x machine and on the Wazuh 5.0.1 machine. Put it, with its checksum file, in a
folder of root, for example `/root`.

On the Wazuh AMI you log in as `wazuh-user`, who cannot open `/root`. Put both files in `/home/wazuh-user`, and use
that folder in place of `/root` in the commands below.

A new Wazuh 5.0.1 AMI answers SSH only about six minutes after it starts. Until then, SSH says "Connection refused".

## Check the tool

First, before you run the file in any way (`--version` included), check it against its published checksum. The
checksum file holds the checksum first, then the name the build gave the file (for example `wazuh-migrate-5.0.1-alpha0.sh`,
not the name you downloaded); this command compares the checksum only, with the file's name on this machine. As your user, with `sudo` (only root can open `/root`):

```
F=/root/wazuh-migrate-5.0.1.sh
echo "$(sudo cut -d' ' -f1 "$F.sha512")  $F" | sudo sha512sum -c -
```

It must say `/root/wazuh-migrate-5.0.1.sh: OK`. If it says `FAILED`, do not run the file: get it again. This
is the check that the file is the one that was published, launcher lines included. Get the checksum from
packages.wazuh.com, as above, not from a copy someone sent you. A file you built yourself has no published checksum.

Once it says `OK`, give the file the name this guide uses, and let only root run it:

```
sudo mv "$F" /root/wazuh-migrate.sh
sudo chmod 700 /root/wazuh-migrate.sh
```

A file you built yourself already has that name: run only the second command.

Then two commands check the file itself. Neither changes anything.

```
sudo /root/wazuh-migrate.sh --version
```

It shows the tool's fingerprint, the version and commit of the ruleset tool it carries, and the identity tool it
carries, for example:

```
wazuh-migrate.sh b8c216b32bfbba37 (tool fingerprint)
ruleset tool wazuh/intelligence-data tools/ruleset-migration 1.3.1 at commit eec36f428ab4bffee0e4fb683c6770e5ffacd6ad (tag rmig-v1.3.1, the pinned version): embedded
identity tool embedded: wazuh/wazuh tools/migration/wazuh-migrate-identity.py at f3da36e4fda342bab5949897fe1b7ef2eec1c58b (sha256 dff28a0fa5f58bf2)
```

The released file says `the pinned version`. A file that says `NOT the pinned version` was built with another ruleset
tool, for testing: do not use it for your migration (see
[Build the migration tool](../../dev/migration/build.md#where-the-ruleset-tool-comes-from)).

```
sudo /root/wazuh-migrate.sh --self-test
```

It checks that the file is not damaged or cut short: the tool it carries against the checksum and fingerprints written
in the same file, and that every script in it can be read. It cannot tell a file that someone changed together with
those values: that is what the published checksum above is for. The last line is `self-test passed`. If it says
`self-test FAILED`, or that the file "is damaged or incomplete", get the file again and check it against its published
checksum.

The next pages run the tool from its folder, as `sudo ./wazuh-migrate.sh`. For `/root`, open a root shell there first
(`sudo -i` starts in `/root`), or give the full path instead: `sudo /root/wazuh-migrate.sh export`.

## Choose where Wazuh 5.0.1 goes

You can install Wazuh 5.0.1 in two ways. The tool works with both. Either way, one Wazuh 4.x deployment goes into one
Wazuh 5.0.1: bringing two different Wazuh 4.x deployments together in one Wazuh 5.0.1 is not supported (their agent IDs,
settings and Server API users would replace one another).

- **New machines.** Wazuh 4.x stays on its machines. You can start it again after the export, and export again just
  before you switch it off (see [Export again before you switch Wazuh 4.x off](export-again.md)). Plan how the agents
  will reach the new machines: moving the name or address they already use spares them a restart (see
  [How your agents will reach Wazuh 5.0.1](#how-your-agents-will-reach-wazuh-500)).
- **The same machine.** You export, remove Wazuh 4.x, install Wazuh 5.0.1 and import. The export file is then your only
  copy of the 4.x data. Read [Install Wazuh 5.0.1](install-5x.md) before the export: it lists what to copy off the
  machine first.

## Keep the stop short

The export stops the Wazuh 4.x manager. The events your agents produce from then until they reach Wazuh 5.0.1 are lost.
A Wazuh 4.x agent keeps some of them while it waits, but it reloads its settings when it first connects to Wazuh 5.0.1
and loses them then: all of them on a Linux agent, part of them on a Windows agent (see
[The agents come in last](import.md#the-agents-come-in-last)). So plan to install Wazuh 5.0.1 and import soon after the
export.

## Choose a passphrase

The export file holds your agents' keys and password hashes, so it is encrypted. Choose a passphrase of at least 12
characters (a few words work well): that is the only rule, and the export says it before you type it. Keep it safe: nobody can open the file without it, you included. See
[Troubleshooting and exit codes](troubleshooting.md#the-passphrase-and-the-file) for how the tool keeps it.
