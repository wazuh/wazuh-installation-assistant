# Install Wazuh 5.x

Install Wazuh 5.x the way you choose, for example with the Wazuh 5.x installation assistant (see
[Installation Assistant Deployments](../installation-assistant-deployments/installation-assistant-deployments.md)).
The migration tool does not install it.

## On new machines

Install Wazuh 5.x on them. Wazuh 4.x can keep running meanwhile, if you started it again after the export. Before you
switch Wazuh 4.x off, export again and import the new file (see
[Export again before you switch Wazuh 4.x off](export-again.md)).

## On the same machine

Here you export, remove Wazuh 4.x, install Wazuh 5.x, and import. Once Wazuh 4.x is gone, the export file is your
only copy of the 4.x data. So:

- **Make the export the very last step before the removal.** The export stops the Wazuh 4.x manager and Filebeat
  before it copies, so no new alert arrives after the copy. Do not start them again before the removal.
- **Copy the file off the machine** before you remove Wazuh 4.x. The file belongs to root and only root can read it,
  so a plain `scp user@host:/root/...` as a normal user fails. On the machine, give your user a copy (replace
  `<your user>` with your user name):

  ```
  sudo install -m 600 -o <your user> /root/wazuh-export-*.gpg ~<your user>/
  ```

  Copy that copy off the machine with `scp`, then delete it on the machine. Before the import, copy the file back the
  same way.
- **Keep the passphrase off the machine too**, and away from the file.
- **Keep a copy of `wazuh-install-files.tar`**, or run the Wazuh 5.x installation in another folder than `/root`. The
  Wazuh 5.x installation assistant's `-a` option deletes any `wazuh-install-files.tar` in the folder where it runs,
  the Wazuh 4.x one included. The import does not need it, but it holds the Wazuh 4.x passwords and certificates if
  you have to go back.
- **Import before the agents can reach Wazuh 5.x**, if you can. For example, import before you open the Wazuh 5.x
  ports 1514 and 1515 to them. Wazuh 4.x agents that reach a Wazuh 5.x that does not know them yet try to enroll
  again, and only the Wazuh 5.x enrollment password stops them. Agents that enrolled anyway get new IDs. The import
  says which IDs another agent took.

The file survives the removal of Wazuh 4.x: the export never writes it where the removal or a reboot deletes files.

## Next step

[Import into Wazuh 5.x](import.md).
