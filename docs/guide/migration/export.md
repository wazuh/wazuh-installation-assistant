# Export from Wazuh 4.x

Run the export as root on the Wazuh 4.x all-in-one machine, or on the **master** of the 4.x cluster (see
[Clusters](clusterized.md)).

## Run it

Go to the folder where `wazuh-migrate.sh` is (the first time you run it on this machine, check it against its published checksum first (see [Check the tool](./before-you-start.md#check-the-tool))), then run one of these:

```
sudo ./wazuh-migrate.sh export                                   # every part
sudo ./wazuh-migrate.sh export --only agents,alerts              # only some parts
sudo ./wazuh-migrate.sh export -o /var/backups/wazuh-export.tar.gz.gpg   # write the file somewhere else
```

By default the file goes to the home of the user who ran `sudo`, named after the machine and the time, for example
`/home/ubuntu/wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg`. It belongs to that user, and only that user and root
can read it (mode `600`), so the user can copy it to Wazuh 5.0.4 with `scp`. Run as root without `sudo`, the file goes
to `/root`. `-o` writes it where you say, readable by root only.

## What happens

1. It asks for a passphrase, twice. See [Before you start](before-you-start.md#choose-a-passphrase).
2. It checks that the copy can be made: the Wazuh version, the free disk space, the health of the alert and archive
   indices it copies, and, when your dashboards are exported, that the dashboard answers.
3. It **stops the Wazuh 4.x manager and Filebeat**, so that nothing arrives after the copy. On a cluster it stops
   every manager, over the same SSH access. The indexer and the dashboard keep running: the copy needs them.
4. It copies each part, one line each.
5. It writes the file and says where it is.

Wazuh 4.x **stays stopped** at the end, and disabled: a restart of the machine does not start it again (its agents
would go back to it).

A run the tool refuses stops nothing. It refuses when the version is not supported, when there is not enough disk for
the copy or in the file's folder, or when no passphrase is given. It also refuses when an alert or archive index it
copies is red: it names those indices, and they must be fixed first, because a red index does not turn green by waiting.
A red index the export does not copy does not stop it. And it refuses when your dashboards are exported and the
dashboard does not answer: start it (`sudo systemctl start wazuh-dashboard`), or leave the dashboards out with `--only`
and the other parts. It also refuses when a file of your rules, decoders, lists, the stock ruleset or the agent groups
has a second name (a hard link), which the export file cannot hold: it names those files, and
`sudo cp -p FILE FILE.new && sudo mv FILE.new FILE` makes each one a file of its own. If the file still cannot be
written after the stop (for example, the folder is full), one line says why in plain words and the next line gives the
command to start Wazuh 4.x again.

**Free disk space.** The export copies the old alerts and archives into `/root/wazuh-migrate`, then writes the file in
your home (`/root` when run as root without `sudo`). It needs about the size they take in the indexer, without their replicas, plus 200 MB. When that disk has
less, it stops before anything changes and gives this command: run it with the tool's folder and the file on a disk
with more room.

```
sudo WAZUH_MIGRATE_HOME=/bigger/disk/wazuh-migrate ./wazuh-migrate.sh export -o /bigger/disk/wazuh-export.tar.gz.gpg
```

Use the same `WAZUH_MIGRATE_HOME` on later exports of this machine. A disk in memory (`tmpfs`) is refused for the file
and its folder: a reboot empties it.

## What you see

At a terminal, the screen is short:

```
Exporting Wazuh 4.14.11 from wazuh-aio (Wazuh 4.x is stopped before the copy)
When you give the passphrase, Wazuh 4.x stops: the events your agents produce from then until the import are lost. To stop here: Ctrl-C (nothing is changed).
The passphrase needs at least 12 characters (a few words work well). You type it twice.
Passphrase for the export file:
Type it again:
Keep this passphrase safe: the file cannot be opened without it.
  Agents        done (3)
  Users         done
  Settings      done
  Your rules    done (3 files of rules, decoders and lists)
  Dashboards    done (2)
  Old alerts    done (5)
  Archives      done (4)
Export finished. The file: /home/ubuntu/wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg (36K).
Wazuh 4.x is stopped, so nothing arrives after the copy. The events your agents produce while it is stopped are lost: install Wazuh 5.0.4 and import soon.
Next: copy the file to your Wazuh 5.0.4 machine. On this machine, as ubuntu (NEW-HOST: the address of your Wazuh 5.0.4 machine, or of a safe machine if you install Wazuh 5.0.4 on this one):
  scp /home/ubuntu/wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg ubuntu@NEW-HOST:
Then, on Wazuh 5.0.4 (the new machine, or this one once Wazuh 4.x is removed and Wazuh 5.0.4 installed), in the folder where you put wazuh-migrate.sh (for example /root; the import finds the file in your home): sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg
Details: /root/wazuh-migrate/export-20261130-102355/report.md
```

When the output goes to a file or a pipe (`sudo ./wazuh-migrate.sh export | tee export.log`), or with `--verbose`,
every line is printed with its time, so the same run takes about a hundred lines (see
[Troubleshooting](troubleshooting.md#the-screen-the-reports-and-the-logs)). The questions and the passphrase are still asked at the terminal.

The screen ends with:

- the file and its size,
- one line saying that Wazuh 4.x is stopped,
- the next step: the copy command, with the file and your user filled in (only `NEW-HOST` is left), and the import
  command, with the file's name,
- the report file, `/root/wazuh-migrate/export-<time>/report.md`. It says what was carried and what was not.

When something cannot be copied, a "To do" list after the next step says what and how to carry it:

- A **closed** alert or archive index (closed to save memory) is opened for the copy and closed again, in one line. One
  that cannot be opened is listed, with the command to open it, then export again.
- An alert or archive index whose name is outside `wazuh-alerts-4.x-*` and `wazuh-archives-4.x-*` (another prefix, a
  copy restored from a snapshot) is listed with its size: the tool carries those names only.
- Your rules, decoders and lists are carried from every folder and file the Wazuh 4.x `<ruleset>` names under
  `/var/ossec/etc` (`<rule_dir>`, `<decoder_dir>`, `<list>`, `<rule_include>`, `<decoder_include>`), not only from
  `etc/rules`, `etc/decoders` and `etc/lists`. One outside `/var/ossec/etc`, or one that does not exist, is listed.

Two things are said while Wazuh 4.x is still there, in one line each and in the report:

- An enrollment password (`/var/ossec/etc/authd.pass`) shorter than 16 characters: Wazuh 5.0.4 needs 16, so the import
  keeps the Wazuh 5.0.4 password (see [Import](import.md#what-the-import-cannot-carry)). To carry yours, make it longer on
  Wazuh 4.x and on the agents that enroll with it, then export again.
- A group whose `agent.conf` is not well-formed XML: the import carries the group and its agents without that file.

## Start Wazuh 4.x again, if you need it

If you install Wazuh 5.0.4 on new machines and need Wazuh 4.x running meanwhile, see
[Export again before you switch Wazuh 4.x off](export-again.md).

**Keep the stop short.** The events your agents produce while the manager is stopped are lost. A Wazuh 4.x agent keeps
some of them while it waits, but it reloads its settings when it first connects to Wazuh 5.0.4 and loses them then: all
of them on a Linux agent, part of them on a Windows agent (see
[The agents come in last](import.md#the-agents-come-in-last)). So install Wazuh 5.0.4 and import soon after the export.

## The installation files

The export reads the Wazuh 4.x admin passwords in the `wazuh-install-files.tar` that the Wazuh 4.x installation
assistant wrote. The assistant writes it in the folder where you ran it, such as `/home/<user>/wazuh-install/`. The
export looks in the current folder, in `/root`, in the folder of `wazuh-migrate.sh`, then in the users' homes
(`/home/*/` and `/home/*/wazuh-install*/`, and says which one it took), or takes the place you give with
`sudo V4_INSTALL_FILES_TAR=/path ./wazuh-migrate.sh export`. To find it: `sudo find / -name wazuh-install-files.tar`. The file keeps the passwords of the install: when the indexer's admin password
was changed since, the export stops before it changes anything and says so. Give the current one then, for example
`sudo V4_INDEXER_ADMIN_PASSWORD='PASSWORD' ./wazuh-migrate.sh export`.

Wazuh 4.x installed another way (with Ansible, for example) has no such file. The export then reads:

- the indexer's admin password in Filebeat's settings (`/etc/filebeat/filebeat.yml`), when Filebeat sends to the
  indexer as `admin` and the password is written there, as the 4.x Ansible playbooks do;
- the Server API user `wazuh`'s password, when it is still the one the 4.x package gives it.

It asks for the others at the terminal, once, before it stops anything, and asks again when the Wazuh 4.x indexer or
Server API refuses the answer. It writes the passwords nowhere: not in a file, a log or the decisions file. Without a
terminal, it stops in one line that names them. Give them then after `sudo`:
`sudo V4_INDEXER_ADMIN_PASSWORD='PASSWORD' V4_API_PASSWORD='PASSWORD' ./wazuh-migrate.sh export`.

On a cluster without the file, the indexer nodes are the ones the master's Filebeat sends to, and the indexer's admin
certificate is read on an indexer node. The export asks for the dashboard's address before it stops anything, or
takes it from `sudo DASHBOARD4_URL=https://ADDRESS ./wazuh-migrate.sh export`.

**The file is lost** (Wazuh 4.x installed with the installation assistant). The export asks for the passwords, as
above. If you do not know them either, set new ones with the Wazuh 4.x passwords tool before the export. On the
indexer node (the all-in-one machine), as root:

```
curl -sO https://packages.wazuh.com/4.14/wazuh-passwords-tool.sh
bash wazuh-passwords-tool.sh -u admin -p 'NEW-PASSWORD'
```

The password needs 8 to 64 characters, with upper and lower case letters, a number and one of `.*+?-`. Without `-p`,
the tool makes one and prints it. It also sets the new password in Filebeat on that machine; on a cluster, it says
what to update on the other nodes. For the Server API user `wazuh`, run it on the master manager (the all-in-one
machine) with an API admin user, for example `wazuh-wui`, whose password is in
`/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml` on the dashboard machine:

```
bash wazuh-passwords-tool.sh -A -au wazuh-wui -ap 'WAZUH-WUI-PASSWORD' -u wazuh -p 'NEW-PASSWORD'
```

Then run the export and give these passwords when it asks.

## Next step

Copy the file to the Wazuh 5.0.4 machine and keep it safe: it holds your agents' keys. Then
[install Wazuh 5.0.4](install-5x.md), if you have not yet, and [import](import.md).
