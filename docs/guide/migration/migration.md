# Migration from 4.x

A Wazuh 4.x deployment cannot be upgraded in place to Wazuh 5.0.0. The Wazuh manager 5.0.0 is a new installation, with other
paths (`/var/wazuh-manager` and `/etc/wazuh-manager` instead of `/var/ossec`), a new configuration format and a new agent
protocol. The Wazuh indexer and the Wazuh dashboard are not upgraded either: they are installed new, and Filebeat is
gone because the Wazuh manager 5.0.0 writes to the Wazuh indexer directly.

The recommended way is the **migration tool**, `wazuh-migrate.sh`. It moves a Wazuh 4.14.x deployment installed with
packages (`.deb` or `.rpm`) to Wazuh 5.0.0: an all-in-one (every Wazuh component on one machine), or a cluster (managers,
indexer nodes and a dashboard on several machines). [Deployment types](./deployments.md) says which deployments that
covers (the installation assistant, Ansible), and where to go for Docker and Kubernetes. You use it in two steps:

1. **Export**, on Wazuh 4.x. Run it on the all-in-one machine, or on the **master** manager of a cluster. It stops the
   Wazuh 4.x manager and Filebeat (on every manager of a cluster), so that nothing arrives after the copy. It leaves
   them stopped. Nothing else changes on any 4.x machine. It writes everything Wazuh 5.0.0 needs into **one encrypted
   file**. You can also ask for only some parts.
2. **Import**, on Wazuh 5.0.0. First you install Wazuh 5.0.0 with the installation assistant. Then you run the import on the
   Wazuh 5.0.0 all-in-one, or on the **master** of the Wazuh 5.0.0 cluster. It loads the file. It does not ask you anything it can
   decide by itself. It ends with a short "To do later" list: what it could not migrate, and what to do about it.

After the import, a third command upgrades your agents to Wazuh 5.0.0. The tool does not install or remove anything.

> **Status.** The tool is a work in progress. It is tested in lab deployments and is **not ready for production use**.
> The cluster mode has run on test machines only so far.

The steps, in order:

- [All in one](./all-in-one.md) and [Clusterized](./clusterized.md): the whole migration, step by step, for each kind
  of deployment.
- [Deployment types](./deployments.md): which deployments the tool covers, and what differs for each one.
- [Before you start](./before-you-start.md): what you need, and how to get and check the tool.
- [Export from Wazuh 4.x](./export.md), [Install Wazuh 5.0.0](./install-5x.md), [Import into Wazuh 5.0.0](./import.md).
- [Upgrade the agents](./upgrade-agents.md), with the tool, or [by hand](./upgrade-agents-by-hand.md).
- [The manager's own machine (agent 000)](./agent-000.md),
  [Export again before you switch Wazuh 4.x off](./export-again.md), [Old alerts and archives](./old-alerts.md),
  [Troubleshooting and exit codes](./troubleshooting.md).

Every option of the tool is listed in
[Migration tool command line options](../../ref/migration/command-line-options.md). The tool's own messages name the
sections of this guide by their titles, for example "migration guide, "Upgrade an agent by hand"".

## Supported versions

- **Wazuh 4.x:** any Wazuh 4.14.x. Tested on 4.14.0 to 4.14.11 (2026-11-27: the export on every release, the import
  from 4.14.0, 4.14.5 and 4.14.11). On Wazuh 4.13 or older, upgrade to Wazuh 4.14.x first. The export refuses any other
  version in one line, before it copies anything.
- **Wazuh 5.0.0:** installed and running before the import. The tool migrates to Wazuh 5.0.0 only: the import refuses
  any other version (5.0.1 or 5.1.0, for example) in one line, before it loads anything. To end on a later Wazuh,
  install Wazuh 5.0.0, import, then upgrade Wazuh as usual.
- The tool knows what each tested 4.x release installs by itself. So it carries only the changes you made. On a later
  4.14.x it uses what 4.14.11 installs, and the settings report says so.
- You can import an all-in-one export into a Wazuh 5.0.0 cluster, and a cluster export into a Wazuh 5.0.0 all-in-one. See
  [Clusterized](clusterized.md).

## What is carried

The file is made of parts. Every part is carried by default. To carry only some, give `--only` and the part names,
separated by commas, for example `--only agents,alerts`.

| Part | What it carries | What the import does with it |
| - | - | - |
| `agents` | Agent IDs, names, keys, groups and group settings. | Registers the agents with the same IDs and keys. They connect to Wazuh 5.0.0 without enrolling again. |
| `users` | Server API users and roles. Indexer users, roles and role mappings. | Creates them again. |
| `settings` | The Wazuh 4.x manager configuration. | Converts it to Wazuh 5.0.0, and says what Wazuh 5.0.0 has no place for. |
| `ruleset` | Your own rules, decoders and lists (not the ones Wazuh ships). | Converts them with the ruleset migration tool, which the tool carries inside. Checks them against your old alerts on the installed Wazuh 5.0.0. Then switches them on. |
| `dashboards` | Your own dashboards, visualizations and saved searches. | Loads them. They read your old alerts. |
| `alerts` | The Wazuh 4.x alert indices, and how long Wazuh 4.x kept them. | Loads them and keeps them as long. |
| `archives` | The Wazuh 4.x archive indices, when Wazuh 4.x has them. | Loads them unchanged and keeps them as long. Makes the index pattern `wazuh-legacy-4x-archives-*` so you can read them in Discover. Wazuh 5.0.0 has no setting to keep a copy of every new event, so new events are not archived. The import says so when Wazuh 4.x archived them. |

**Not carried:** each agent's own state, that is the software and hardware inventory, the file integrity baselines
and the SCA results. The agents send it again to Wazuh 5.0.0.

## Choose a path

There are two ways to migrate. The tool works with both and carries the same data.

| | New hosts (recommended) | Same hosts |
| - | ----------------------- | ---------- |
| The 4.x deployment | Stays. The export stops only its Wazuh manager and Filebeat. | Removed after the export. |
| Rollback | Start the 4.x Wazuh manager again and point the agents back to it (agents still on 4.x only). | Only by installing 4.x again and restoring your backups. |
| 4.x alerts and archives | Loaded into Wazuh 5.0.0 by the import. They also stay in the 4.x Wazuh indexer as long as you keep it. | Loaded into Wazuh 5.0.0 by the import. The export file is your only copy once 4.x is removed. |
| Downtime | From the export's stop of the 4.x Wazuh manager until the agents reach Wazuh 5.0.0. You can start 4.x again meanwhile and export again just before you switch. | From the export's stop of the 4.x Wazuh manager until Wazuh 5.0.0 is installed and the import is done. |
| Operating system | The new hosts run an operating system that Wazuh 5.0.0 supports. | The hosts must already run an operating system that Wazuh 5.0.0 supports. |
| Agent address | Point the agents to the new hosts: move the name or address they use, or edit each agent. | Stays the same. |

The events your agents produce while no Wazuh manager takes them are lost. A Wazuh 4.x agent keeps some of them while
it waits, but it reloads its settings when it first connects to Wazuh 5.0.0 and loses them then: all of them on a Linux
agent, part of them on a Windows agent. So keep the downtime short (see
[Before you start](./before-you-start.md#keep-the-stop-short)).

An agent upgraded to Wazuh 5.0.0 connects to the Wazuh manager on port `1517`, which the 4.x Wazuh manager does not have, so it
cannot go back to 4.x. Upgrade the agents only once the migration is checked and you no longer need the rollback.

## Without the tool

You can also move a deployment by hand, as the Wazuh manager guide
[Migrating a Wazuh manager from 4.x to Wazuh 5.0.0](https://github.com/wazuh/wazuh/blob/v5.0.0/docs/guide/migration/manager-4x-to-5x.md)
describes:

- the agents (IDs, names, keys, groups) and, if you want them, the Server API users and the enrollment password, with
  [`wazuh-migrate-identity.py`](https://github.com/wazuh/wazuh/blob/v5.0.0/tools/migration/wazuh-migrate-identity.py)
  (the migration tool uses it too, inside its one file);
- the configuration of the Wazuh manager, the rules, the decoders and the CDB lists, rewritten by hand for Wazuh 5.0.0;
- the Wazuh indexer users and roles and the Wazuh dashboard objects, created again by hand;
- the 4.x alerts and inventory, kept in the 4.x Wazuh indexer, or moved with a snapshot of the 4.x indices restored in
  the Wazuh indexer 5.0.0. The Wazuh indexer 5.0.0 can only restore indices created on OpenSearch 2.x (Wazuh 4.4.0 and
  later).
