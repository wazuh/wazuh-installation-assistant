# Monitoring the Wazuh manager host

On Wazuh 4.x, the manager also watched the machine it ran on, as agent 000: file integrity (syscheck), log collection
(localfile), rootcheck and SCA. The Wazuh 5.0.0 manager does not: its configuration has none of these.

The import installs nothing for this. Its "To do later" list says so; on a cluster it names the 4.x manager machines.
Its report (`/root/wazuh-migrate/import/report.md`) lists the settings of the 4.x manager's own monitoring that differ
from what the Wazuh 4.x package sets (a file you added to watch, a log, a command), as XML you can paste. A log file that
a Wazuh 4.x package sets by itself (such as `audit.log` on Red Hat) is not listed, because the Wazuh 5.0.0 agent reads it
already. The alerts of agent 000 stay in the old alerts.

The report does not show the value of a `<command>` (a command line can hold a password). In its place it names where
the value is: the 4.x manager, its file and the block, such as
`COPY FROM wazuh-1 /var/ossec/etc/ossec.conf: /ossec_config[1]/localfile[2]/command`, the `<command>` of the second
`<localfile>` in the first `<ossec_config>` of that file on the 4.x manager `wazuh-1`. Copy each value from that file.
On the same machine, Wazuh 4.x is removed before the import, so keep a copy of those `<localfile>` blocks before you
remove it. On a cluster, keep the blocks of every Wazuh manager node: each node has its own `ossec.conf`.

A default Wazuh 4.14 `ossec.conf` has two of these blocks: `netstat -tulpn` and `last -n 20`. On Wazuh 5.0.0, the
output of a command is not handled as on Wazuh 4.x:

- It is stored only when **Index unclassified events** is on, and it is off by default. To switch it on, in the
  Wazuh 5.0.0 dashboard go to **Ruleset management** > **Overview**, select the **Standard** space, open **Actions** >
  **Edit**, switch on **Index unclassified events** under **Settings**, and click **Save**. The Wazuh 5.0.0
  documentation explains it in "Enabling unclassified events storage", on its page about the Wazuh indexer indices.
- It is stored as unclassified events, in `wazuh-events-v5-unclassified`: no Wazuh 5.0.0 integration decodes it.
- No stock rule alerts on it. On Wazuh 4.x, stock rules did, for example rule 533 "Listened ports status (netstat)
  changed (new port opened or closed)."

To keep watching that machine, install a Wazuh 5.0.0 agent on it. This worked in a lab, on a Red Hat 9 Wazuh 5.0.0
manager. Do these steps as root on that machine.

## 1. Install the Wazuh 5.0.0 agent

Install it beside the manager. Get the package from packages.wazuh.com, or from the `artifact_urls.yaml` that Wazuh 5.0.0
was installed from (`wazuh_agent_x86_64_rpm`, `wazuh_agent_amd64_deb`). The first line below shows the package's
address in that file; the second downloads it into the current folder. Then install it, as root.

On Red Hat, Rocky, AlmaLinux, Amazon Linux and other `dnf` systems:

```
grep wazuh_agent_x86_64_rpm artifact_urls.yaml
curl -fLO <the address it shows, without the quotes>
dnf install -y ./wazuh-agent-5.0.0.x86_64.rpm
```

On Ubuntu and Debian:

```
grep wazuh_agent_amd64_deb artifact_urls.yaml
curl -fLO <the address it shows, without the quotes>
apt-get install -y ./wazuh-agent_5.0.0-1_amd64.deb
```

Use the file name of the package you downloaded. It does not start yet. The Wazuh 5.0.0 agent ignores `WAZUH_MANAGER` and
needs a token (step 2).

## 2. Enroll it with a token

The token is made on the Wazuh 5.0.0 manager (only it has `wazuh-manager-authd`), with the Wazuh 5.0.0 manager's IP
address as `IP`. The token file is written for root only and deleted right after. The token enrolls one agent
(`--max-uses 1`) and expires after 30 days. If you made one and did not use it, revoke it on the Wazuh 5.0.0 manager
with the id shown when it was made (`--list-enrollment-tokens` lists them):

```
/var/wazuh-manager/bin/wazuh-manager-authd --revoke-enrollment-token ID
```

When the machine to watch is the Wazuh 5.0.0 manager itself:

```
umask 077
/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP --max-uses 1 > /root/own.token
/var/ossec/bin/wazuh-agent-auth --token-file /root/own.token
rm -f /root/own.token
systemctl enable --now wazuh-agent
```

When it is another machine (for example a Wazuh 4.x manager machine you keep, as the "To do later" list names on a
cluster), make the token on the Wazuh 5.0.0 manager and copy it over with a user who can log in to that machine with SSH
and use `sudo` there. Many systems do not let root log in with SSH (Ubuntu, for example). Replace `MACHINE` with that
machine's address and `USER` with that user.

First, once: let root on the Wazuh 5.0.0 manager log in to that machine as `USER` with an SSH key. Skip this if
`sudo ssh USER@MACHINE true` already works without a password:

```
# on the Wazuh 5.0.0 manager
sudo ssh-keygen -t ed25519 -N "" -f /root/.ssh/id_ed25519      # only if /root/.ssh/id_ed25519 does not exist
sudo ssh-copy-id -i /root/.ssh/id_ed25519.pub USER@MACHINE     # asks for USER's password on that machine once
```

The first time, `ssh-copy-id` asks whether to trust that machine ("Are you sure you want to continue connecting"):
answer `yes`.

If `USER` has no password there (a cloud image with keys only), add the line of `/root/.ssh/id_ed25519.pub` to
`~USER/.ssh/authorized_keys` on that machine by another way, for example from your own computer.

Then make the token and copy it:

```
# on the Wazuh 5.0.0 manager, as root
umask 077
/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP --max-uses 1 > /root/own.token
scp /root/own.token USER@MACHINE:own.token && rm -f /root/own.token
```

Then enroll on that machine:

```
# on that machine, as USER
sudo install -m 600 -o root -g root ~/own.token /root/own.token && rm -f ~/own.token
sudo /var/ossec/bin/wazuh-agent-auth --token-file /root/own.token
sudo rm -f /root/own.token
sudo systemctl enable --now wazuh-agent
```

If root can log in to that machine with SSH, the copy is one line, and the enrollment runs there as root without
`sudo`:

```
scp /root/own.token root@MACHINE:/root/own.token && rm -f /root/own.token
```

`enable --now` starts the agent and keeps it started after a reboot (the package leaves the service disabled).

The token's details and a warning about using an IP address on the screen are expected. `wazuh-agent-auth` says
"enrolled id=..." and "Trust anchor installed".

## 3. Add the settings the report lists

Add the settings that the import's report lists to `/var/ossec/etc/ossec.conf`, inside `<ossec_config>`. Where the
report says `COPY FROM ...`, put the value of that `<command>` from the 4.x `ossec.conf`. Their output is stored
only when **Index unclassified events** is on, and no stock rule alerts on it (see above). Then restart the agent:

```
systemctl restart wazuh-agent
```

It shows in the dashboard as a new agent, with a new ID (not 000).
