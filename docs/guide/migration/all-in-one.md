# All in one

Migrate an all-in-one deployment (every Wazuh 4.x component on one machine) to Wazuh 5.0.0 with the migration tool. Read
[Migration guide](./migration.md) first: it says what is carried and the differences between the two paths. Each
step links the page that explains it.

> [!NOTE]
> You need root user privileges to run all the commands described below. The examples put `sudo` in front.

## New host

Wazuh 4.x stays on its host. The export stops only its Wazuh manager and Filebeat.

1. **Get ready.** Read [Before you start](./before-you-start.md): what each machine needs, the passphrase, and how to
   get `wazuh-migrate.sh` on both hosts and check it against its published checksum, then with `--self-test`.

2. **Install Wazuh 5.0.0 on the new host.** Follow [All in one](../installation-assistant-deployments/all-in-one.md). If the
   agents will reach the new host through a DNS name, or through an address that is not on its network interfaces, add
   it with `-as|--agent-san`:

    ```bash
    curl -fsSO https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-install-5.0.0.sh && sudo bash ./wazuh-install-5.0.0.sh -a -as <AGENT_ADDRESS>
    ```

    Do not point any agent to the new host yet: the Wazuh manager does not know them until the import. The 4.x agents
    that reach it before try to enroll again, and an agent that enrolls in that time, such as a new agent, takes an ID
    that the import needs. See [Install Wazuh 5.0.0](./install-5x.md).

3. **Export, on the 4.x host.**

    ```bash
    sudo ./wazuh-migrate.sh export
    ```

    It asks for a passphrase, stops the Wazuh manager and Filebeat, copies everything into one file and says where the
    file is. The Wazuh indexer and the Wazuh dashboard keep running, so you can still consult the 4.x data. From now on,
    the events your agents produce are lost until they reach Wazuh 5.0.0: they lose what they kept when they first
    connect to it (all of it on Linux, part of it on Windows). See [Export from Wazuh 4.x](./export.md).

4. **Copy the file to the new host**. It holds your agents' keys: handle it like a password. The export writes it in
   the home of the user who ran `sudo` (only that user and root can read it), and its last lines give the copy command
   with the file's name and your user filled in. Only `NEW-HOST`, the address of your Wazuh 5.0.0 machine, is left.
   For example, as the user `ubuntu` on the 4.x host:

    ```bash
    scp /home/ubuntu/wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg ubuntu@NEW-HOST:
    ```

   On the new host the file is then in your user's home. Delete both copies once the migration is checked. See also
   [Install Wazuh 5.0.0](./install-5x.md#on-the-same-machine).

5. **Import, on the new host**, in the folder where you put `wazuh-migrate.sh` (for example `/root`; the import finds
   the file in your home). The export printed this command with your file's name:

    ```bash
    sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg
    ```

    Without a file name, the import takes the export file it finds in that folder, in `/root` or in a user's home. It
    asks the passphrase, loads every part, registers the agents last and ends with a "To do later" list. See
    [Import into Wazuh 5.0.0](./import.md).

6. **Point the agents to the new host.** Move the DNS name or the address the agents use to the new host: they
   reconnect by themselves, without a restart. Or change `<client><server><address>` in the `ossec.conf` of each agent
   and restart it, which drops the events the agent kept. Either way, each agent reloads its settings once on its first
   connection, and can lose the events it kept then (see
   [The agents come in last](./import.md#the-agents-come-in-last)). The file, the line and the restart on Linux,
   Windows and macOS are in [Pointing the Wazuh agents to Wazuh 5.0](./upgrade-agents.md#pointing-the-wazuh-agents-to-wazuh-50);
   the import's report has the same with your addresses filled in.

7. **Upgrade the agents**, once they show as connected and you no longer need the rollback:

    ```bash
    sudo ./wazuh-migrate.sh import --upgrade-agents
    ```

    Agents that reach Wazuh 5.0.0 at the same address as on 4.x need nothing more. An agent whose manager address you
    changed (by name or IP address) needs `--agents-moved` with its ID: the tool cannot see the change. The "To do
    later" list gives the command with them, for example:

    ```bash
    sudo ./wazuh-migrate.sh import --upgrade-agents --agents-moved 002,003
    ```

    See [Upgrade the agents](./upgrade-agents.md).

8. **Do what the "To do later" list says.** See [After the migration](#after-the-migration).

If Wazuh 4.x has to run while you install and import, see
[Export again before you switch Wazuh 4.x off](./export-again.md).

To roll back, stop the Wazuh manager 5.0.0, start the 4.x one again with `sudo systemctl enable --now wazuh-manager filebeat`,
and point the agents back to the 4.x host. This works only for agents that still run 4.x. Stopping the Wazuh manager
5.0.0 drops the events it received in its last seconds (Wazuh 5.0.0 does not keep its queues on disk).

When you no longer need the 4.x deployment or the rollback, remove it with the 4.x installation assistant:
`bash wazuh-install.sh -u` on the 4.x host.

## Same host

On the same host, 4.x is removed before Wazuh 5.0.0 is installed. Before you choose this path, check its costs:

- The downtime lasts from the export's stop of the 4.x Wazuh manager until the import is done.
- There is no simple rollback: removing 4.x removes its configuration and its data. To go back, remove Wazuh 5.0.0
  first, with the Wazuh 5.0.0 installation assistant (`sudo bash wazuh-install-5.0.0.sh -u`), install 4.x again, then
  restore your backup with the
  [Wazuh 4.x restore guide](https://documentation.wazuh.com/4.14/migration-guide/restoring/wazuh-central-components.html).
  What Wazuh 4.x indexed between the backup and the export is lost, so back up right before the export.
- The host must already run an operating system that Wazuh 5.0.0 supports. See
  [Before you start](./before-you-start.md#the-wazuh-500-machines).
- Once 4.x is removed, the export file is your only copy of the 4.x data.

1. **Get ready and back up.** Read [Before you start](./before-you-start.md) and back up the 4.x deployment.

2. **Export, as the very last step before the removal.**

    ```bash
    sudo ./wazuh-migrate.sh export
    ```

    Do not start the Wazuh manager or Filebeat again before the removal.

3. **Copy the file, and the passphrase, off the host**, and keep a copy of `wazuh-install-files.tar`. See
   [On the same machine](./install-5x.md#on-the-same-machine) for the commands. Also copy off the host your backup (the
   4.x backup guide keeps it in `/root/wazuh_files_backup/`) and the `<localfile>` blocks with a `<command>` in
   `/var/ossec/etc/ossec.conf` (see [Monitoring the Wazuh manager host](./agent-000.md)), before step 4 removes 4.x.

4. **Remove 4.x.** Run the 4.x installation assistant with `-u`. It removes the Wazuh manager, the Wazuh indexer with its
   data, Filebeat and the Wazuh dashboard. If you no longer have `wazuh-install.sh`, download it again with
   `curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh`.

    ```bash
    sudo bash wazuh-install.sh -u
    ```

    The Wazuh manager 5.0.0 package refuses to install while a 4.x Wazuh manager is on the host. The export file stays:
    the export never writes it where the removal deletes files.

5. **Install Wazuh 5.0.0.** Follow [All in one](../installation-assistant-deployments/all-in-one.md). Run it in another folder
   than `/root`, or keep your copy of `wazuh-install-files.tar`: `-a` deletes any `wazuh-install-files.tar` in the
   folder where it runs. Your agents can reach Wazuh 5.0.0 before the import: Wazuh 5.0.0 refuses them until the import
   registers them, and they cannot enroll again with a new ID (see
   [Install Wazuh 5.0.0](./install-5x.md#on-the-same-machine)).

6. **Import.** Copy the file back to your home if you moved it. Then, in the folder where you put `wazuh-migrate.sh`
   (for example `/root`), run the command the export printed: the import finds the file in your home (without a file
   name, it looks in the current folder, in `/root` and in the users' homes).

    ```bash
    sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg
    ```

    The agents connect again on port `1514` with their keys, without enrolling again: their address did not change.
    The "To do later" list says so, with nothing to point. On their first connection, they reload their settings once,
    and can lose the events they kept during the stop (see
    [The agents come in last](./import.md#the-agents-come-in-last)).

7. **Upgrade the agents** and **do what the "To do later" list says**, as in steps 7 and 8 of [New host](#new-host).

## After the migration

- **The "To do later" list.** Each line says what to do. The details are in `/root/wazuh-migrate/import/report.md`.
- **Agent 000.** Wazuh 5.0.0 has no agent `000`: to keep watching the host of the Wazuh manager, install a Wazuh 5.0.0 agent on
  it. See [Monitoring the Wazuh manager host](./agent-000.md).
- **Rootcheck files of the `default` group.** If the 4.x agents log `No rootcheck_files file`, copy the `*.txt` files of
  the 4.x `default` group (`/var/ossec/etc/shared/default/` on a 4.x host you kept) to
  `/etc/wazuh-manager/shared/default/` on Wazuh 5.0.0, with owner `wazuh-manager:wazuh-manager` and mode `0660`. A change to a
  group's files makes its 4.x agents reload their settings: do it once they have sent what they kept.
- **The legacy ports.** Once no 4.x agent is left, retire the legacy channel and close ports `1514` and `1515`, as
  described in [Close the legacy ports 1514 and 1515](../security.md#close-the-legacy-ports-1514-and-1515).
- **New agents.** Enroll them with an enrollment token, as the summary of the installation assistant shows.
