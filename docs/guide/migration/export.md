# Export from Wazuh 4.x

Run the export as root on the Wazuh 4.x all-in-one machine, or on the **master** of the 4.x cluster (see
[Clusters](clusterized.md)).

## Run it

Go to the folder where `wazuh-migrate.sh` is, then run one of these:

```
sudo ./wazuh-migrate.sh export                                   # every part
sudo ./wazuh-migrate.sh export --only agents,alerts              # only some parts
sudo ./wazuh-migrate.sh export -o /var/backups/wazuh-export.tar.gz.gpg   # write the file somewhere else
```

By default the file goes to `/root`, named after the machine and the time, for example
`/root/wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg`.

## What happens

1. It asks for a passphrase, twice. See [Before you start](before-you-start.md#choose-a-passphrase).
2. It checks that the copy can be made: the Wazuh version, and the free disk space.
3. It **stops the Wazuh 4.x manager and Filebeat**, so that nothing arrives after the copy. On a cluster it stops
   every manager, over the same SSH access. The indexer and the dashboard keep running: the copy needs them.
4. It copies each part, one line each.
5. It writes the file and says where it is.

Wazuh 4.x **stays stopped** at the end.

A run the tool refuses stops nothing. It refuses when the version is not supported, when there is not enough disk for
the copy or in the file's folder, or when no passphrase is given. If the file still cannot be written after the stop
(for example, the folder is full), one line says why in plain words and the next line gives the command to start
Wazuh 4.x again.

## What you see

```
Exporting Wazuh 4.14.11 from wazuh-aio (Wazuh 4.x is stopped before the copy)
Passphrase for the export file:
Type it again:
Keep this passphrase safe: the file cannot be opened without it.
  Agents        done (3)
  Users         done
  Settings      done
  Your rules    done (3 files)
  Dashboards    done (2)
  Old alerts    done (5)
  Archives      done (4)
Export finished. The file: /root/wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg (36K).
Wazuh 4.x is stopped, so nothing arrives after the copy. Your agents keep only their last few minutes of events while it is stopped: install Wazuh 5.0.0 and import soon. To start it again meanwhile, sudo systemctl start wazuh-manager filebeat (then export again just before you switch).
Next: copy the file to the Wazuh 5.0.0 machine (keep it safe: it holds your agents' keys), then run there: sudo ./wazuh-migrate.sh import wazuh-export-wazuh-aio-20261130-102355.tar.gz.gpg
Details: /root/wazuh-migrate/export-20261130-102355/report.md
```

The screen ends with:

- the file and its size,
- one line saying that Wazuh 4.x is stopped, with the command to start it again,
- the next step,
- the report file, `/root/wazuh-migrate/export-<time>/report.md`. It says what was carried and what was not.

## Start Wazuh 4.x again, if you need it

If you install Wazuh 5.0.0 on new machines and need Wazuh 4.x running meanwhile, start it again with the command the
screen gives:

```
sudo systemctl start wazuh-manager filebeat
```

Then run the export again just before you switch. An export of a stopped Wazuh 4.x works: it uses what the first
export read of your agents while the manager ran. See
[Export again before you switch Wazuh 4.x off](export-again.md).

**Keep the stop short.** While the manager is stopped, your agents keep their events and send them once they reach a
manager again, but only their last few minutes: a Wazuh 4.x Linux agent keeps about its last 1,000 events (about 10
minutes at a normal rate) and drops the older ones. Windows event logs wait in the Windows event log. Even so, each
Wazuh 4.x agent reloads its settings once when it first connects to Wazuh 5.0.0, and the events it kept can be lost then
(see [The agents come in last](import.md#the-agents-come-in-last)). So install Wazuh 5.0.0 and import soon after the
export.

## The installation files

The export needs the `wazuh-install-files.tar` that the Wazuh 4.x installation assistant wrote: it holds the admin
passwords. It looks in the current folder and in `/root`. When it cannot find it, it asks where it is.

## Next step

Copy the file to the Wazuh 5.0.0 machine and keep it safe: it holds your agents' keys. Then
[install Wazuh 5.0.0](install-5x.md), if you have not yet, and [import](import.md).
