# Install Wazuh 5.0.0

Install Wazuh 5.0.0 the way you choose, for example with the Wazuh 5.0.0 installation assistant (see
[Installation Assistant Deployments](../installation-assistant-deployments/installation-assistant-deployments.md)).
The migration tool does not install it.

## On new machines

Install Wazuh 5.0.0 on them. Wazuh 4.x can keep running meanwhile, if you started it again after the export. Before you
switch Wazuh 4.x off, export again and import the new file (see
[Export again before you switch Wazuh 4.x off](export-again.md)).

## On the same machine

Here you export, remove Wazuh 4.x, install Wazuh 5.0.0, and import. Once Wazuh 4.x is gone, the export file is your
only copy of the 4.x data. So:

- **Make the export the very last step before the removal.** The export stops the Wazuh 4.x manager and Filebeat
  before it copies, so no new alert arrives after the copy. Do not start them again before the removal.
- **Copy the file off the machine** before you remove Wazuh 4.x. The file belongs to root and only root can read it,
  so a plain `scp user@host:/root/...` as a normal user fails. On the machine, give your user a copy. Write the
  file's whole name, as the export printed it, and replace `<your user>` with your user name (a `*` in the name does
  not work: your own shell cannot list `/root`):

  ```
  sudo install -m 600 -o <your user> /root/wazuh-export-<machine>-<time>.tar.gz.gpg ~<your user>/
  ```

  Copy that copy off the machine with `scp`, then delete it on the machine. Before the import, copy the file back the
  same way.
- **Keep the passphrase off the machine too**, and away from the file.
- **Keep a copy of the commands the manager ran to watch its own machine**, if any: the `<localfile>` blocks with a
  `<command>` in `/var/ossec/etc/ossec.conf`. The import's report lists them, but not the command lines, which can hold
  a password (see [The manager's own machine (agent 000)](agent-000.md)).
- **Keep a copy of `wazuh-install-files.tar`**, or run the Wazuh 5.0.0 installation in another folder than `/root`. The
  Wazuh 5.0.0 installation assistant's `-a` option deletes any `wazuh-install-files.tar` in the folder where it runs,
  the Wazuh 4.x one included. The import does not need it, but it holds the Wazuh 4.x passwords and certificates if
  you have to go back.
- **Your agents may reach Wazuh 5.0.0 before the import.** There is nothing to close for it. Until the import registers
  them, Wazuh 5.0.0 refuses them: they try to enroll again, and the Wazuh 5.0.0 enrollment password, which they do not
  have, refuses that too. The import puts the Wazuh 4.x password in place only after the agents. Then each agent
  connects with its own ID and key. An agent that enrolled anyway, for example with the Wazuh 5.0.0 password you gave
  it, gets a new ID. The import keeps it with that ID and its Wazuh 4.x groups, and says which agent lost its ID to it.

The file survives the removal of Wazuh 4.x: the export never writes it where the removal or a reboot deletes files.

## Next step

[Import into Wazuh 5.0.0](import.md).
