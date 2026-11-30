# The manager's own machine (agent 000)

On Wazuh 4.x, the manager also watched the machine it ran on, as agent 000: file integrity (syscheck), log collection
(localfile), rootcheck and SCA. The Wazuh 5.x manager does not: its configuration has none of these.

The import installs nothing for this. Its "To do later" list says so; on a cluster it names the 4.x manager machines.
Its report (`/root/wazuh-migrate/import/report.md`) lists the settings of the 4.x manager's own monitoring that differ
from what the Wazuh 4.x package sets (a file you added to watch, a log, a command), as XML you can paste. A log file that
a Wazuh 4.x package sets by itself (such as `audit.log` on Red Hat) is not listed, because the Wazuh 5.x agent reads it
already. The alerts of agent 000 stay in the old alerts.

To keep watching that machine, install a Wazuh 5.x agent on it. This worked in a lab, on a Red Hat 9 Wazuh 5.x
manager. Do these steps as root on that machine.

## 1. Install the Wazuh 5.x agent

Install it beside the manager. Get the package from packages.wazuh.com, or from the `artifact_urls.yaml` that Wazuh 5.x
was installed from (`wazuh_agent_x86_64_rpm`, `wazuh_agent_amd64_deb`). For example:

```
dnf install -y ./wazuh-agent-5.0.0.x86_64.rpm
```

It does not start yet. The Wazuh 5.x agent ignores `WAZUH_MANAGER` and needs a token (step 2).

## 2. Enroll it with a token

The token is made on the Wazuh 5.x manager (only it has `wazuh-manager-authd`), with the Wazuh 5.x manager's IP
address as `IP`. The token file is written for root only and deleted right after.

When the machine to watch is the Wazuh 5.x manager itself:

```
umask 077
/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP > /root/own.token
/var/ossec/bin/wazuh-agent-auth --token-file /root/own.token
rm -f /root/own.token
systemctl enable --now wazuh-agent
```

When it is another machine (for example a Wazuh 4.x manager machine you keep, as the "To do later" list names on a
cluster), make the token on the Wazuh 5.x manager and copy it over. Replace `MACHINE` with that machine's address:

```
# on the Wazuh 5.x manager
umask 077
/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP > /root/own.token
scp /root/own.token root@MACHINE:/root/own.token && rm -f /root/own.token
```

Then enroll on that machine:

```
# on that machine
chmod 600 /root/own.token
/var/ossec/bin/wazuh-agent-auth --token-file /root/own.token
rm -f /root/own.token
systemctl enable --now wazuh-agent
```

The copy above needs root to log in to that machine with SSH. Many systems do not allow it (Ubuntu cloud images, for
example). Then copy it with a user who can log in there and use `sudo` (replace `USER` with that user):

```
# on the Wazuh 5.x manager, after making /root/own.token as above
scp /root/own.token USER@MACHINE:own.token && rm -f /root/own.token
# on that machine, as USER
sudo install -m 600 -o root -g root ~/own.token /root/own.token && rm -f ~/own.token
sudo /var/ossec/bin/wazuh-agent-auth --token-file /root/own.token
sudo rm -f /root/own.token
sudo systemctl enable --now wazuh-agent
```

The `scp` runs as root on the manager, so root there needs an SSH key that `USER` accepts on that machine. If it has
none, copy the file in two steps through a machine that reaches both.

`enable --now` starts the agent and keeps it started after a reboot (the package leaves the service disabled).

The token's details and a warning about using an IP address on the screen are expected. `wazuh-agent-auth` says
"enrolled id=..." and "Trust anchor installed".

## 3. Add the settings the report lists

Add the settings that the import's report lists to `/var/ossec/etc/ossec.conf`, inside `<ossec_config>`. Then restart
the agent:

```
systemctl restart wazuh-agent
```

It shows in the dashboard as a new agent, with a new ID (not 000).
