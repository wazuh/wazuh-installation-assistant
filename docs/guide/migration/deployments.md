# Deployment types

The migration tool works on machines where Wazuh is installed from packages (`.deb` or `.rpm`) and runs as system
services. It moves such a Wazuh 4.14.x deployment to a Wazuh 5.0.0 deployment installed the same way. This page says
which kinds of deployment that covers, and what to do for each one.

| Deployment | Migrated with the tool | Read |
| - | - | - |
| Installation assistant, all in one | Yes. Tested. | [All in one](./all-in-one.md) |
| Installation assistant, cluster | Yes. Tested. | [Distributed deployment](./clusterized.md) |
| AMI and OVA | Yes. Tested with the AMI, on a new machine and on the same machine. The OVA in place and on a new VM: the same steps, with the differences below. | [AMI and OVA](#ami-and-ova) |
| Ansible (`wazuh-ansible`) | Yes. Tested on a cluster, on new hosts. | [Ansible](#ansible) |
| Docker | No | [Migrating Docker and Kubernetes deployments](#migrating-docker-and-kubernetes-deployments) |
| Kubernetes | No | [Migrating Docker and Kubernetes deployments](#migrating-docker-and-kubernetes-deployments) |

## Installation assistant

Wazuh 4.x installed with the installation assistant (`wazuh-install.sh`), as an all-in-one machine or as a cluster,
and Wazuh 5.0.0 installed with its installation assistant. This is the case the guide describes step by step: follow
[All in one](./all-in-one.md) or [Distributed deployment](./clusterized.md).

## AMI and OVA

Wazuh 4.x from the Wazuh AMI (or OVA), and Wazuh 5.0.0 from the Wazuh 5.0.0 AMI (or OVA) or installed on the same
machine. The steps are the ones of [All in one](./all-in-one.md), with these differences.

The Wazuh 4.14 OVA runs in FIPS mode, as RHEL and Amazon Linux hosts in regulated places do. The tool works there: it
uses only hashes FIPS mode allows, and it checks them before it stops or changes anything. If a machine still refuses
one, the run stops at once, says which, and nothing is changed.

**On a new machine** (the 4.x AMI, then a new 5.0.0 AMI):

1. **Launch the Wazuh 5.0.0 AMI on an address your agents do not use.** Keep the Elastic IP (or the DNS name) on the
   4.x machine until you switch. Do not point any agent to the new machine yet. It answers SSH about six minutes after
   it starts. Copy the tool and its checksum file to `/home/wazuh-user` on both machines, and check it there before you run it (see
   [Get the tool](./before-you-start.md#get-the-tool) and [Check the tool](./before-you-start.md#check-the-tool)).
2. **Export, on the 4.x AMI.** The 4.x AMI has no `wazuh-install-files.tar`, so the export asks for the Wazuh 4.x
   passwords of the indexer user `admin` and of the Server API user `wazuh`. Unless you changed them, both are the
   machine's EC2 instance ID with its first letter in capitals: `I-` and the rest of the ID, where the ID is `i-` and
   the rest.
3. **Copy the file to the new machine.** The export writes it in the home of the image's user (`wazuh-user`, who ran
   `sudo`), owned by that user, and prints the copy command with the file's name. Only `NEW-HOST`, the address of the
   Wazuh 5.0.0 AMI, is left to fill in. For example:

   ```
   scp /home/wazuh-user/wazuh-export-ip-198-51-100-10-20261130-102355.tar.gz.gpg wazuh-user@NEW-HOST:
   ```

4. **Import, on the Wazuh 5.0.0 AMI**, in `/home/wazuh-user`, with the command the export printed (for a nightly or
   pre-release Wazuh 5.0.0, step 7 first):

   ```
   sudo ./wazuh-migrate.sh import wazuh-export-ip-198-51-100-10-20261130-102355.tar.gz.gpg
   ```

   The Wazuh 5.0.0 AMI enrolls an agent of its own as ID `001`, an ID your agents need. The import moves it out of the
   way and enrolls it again with a new ID after your agents, and says so in one line (see
   [This machine's own agent](./import.md#this-machines-own-agent)).
5. **Switch:** move the Elastic IP to the new machine
   (`aws ec2 associate-address --allocation-id <allocation> --instance-id <new instance> --allow-reassociation`), or
   move the DNS name. Your agents reconnect with their IDs and keys within seconds.
6. **Before you upgrade the agents,** add the Elastic IP (or the DNS name) to the Wazuh 5.0.0 certificate: the AMI's
   certificate carries the machine's own addresses only. See
   [Adding an address to the Wazuh manager certificate](./upgrade-agents.md#adding-an-address-to-the-wazuh-manager-certificate).
   `--upgrade-agents` names every agent that needs it and upgrades none of them until then.
7. **A Wazuh 5.0.0 AMI that is not a published release** (nightly or pre-release) has no agent package list, and none
   ships with the AMI: put one in `/root` as `artifact_urls.yaml` **before the import** (step 4). Take it where the build
   was published: a pre-release has its own list, published with its packages; for a nightly, the nightly list,
   `https://ADDRESS/nightly/5.0.0/artifact-urls/artifact_urls_5.0.0-latest.yaml`, where ADDRESS is the place your nightly
   packages come from. A published release needs no list. The import then sets the package location before your agents
   come in. Put there after the import, the first `--upgrade-agents` restarts the manager once to
   set it, and the connected agents lose a few events (see
   [Agent upgrade packages](./upgrade-agents.md#agent-upgrade-packages)).

The export stops and disables the Wazuh 4.x manager and Filebeat, so a restart of the 4.x machine does not start them
again.

**On the same machine** (the 4.x AMI becomes Wazuh 5.0.0): follow [All in one, Same host](./all-in-one.md#same-host),
with steps 2 and 3 above for the export and the copy, and:

- The AMI has no `wazuh-install.sh`. Download the 4.14 one before you remove Wazuh 4.x:
  `curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh`.
- After you install Wazuh 5.0.0, switch off the 4.x image's heap service, or it doubles the Wazuh indexer's memory at
  the next restart of the machine: `sudo systemctl disable updateIndexerHeap.service`.
- Import in `/home/wazuh-user`, where the export wrote the file, with the command the export printed.
- If your agents use the Elastic IP or a public name, add it to the certificate before `--upgrade-agents` (step 6).

**The OVA.** The steps are the same as for the AMI, with these differences:

- **Passwords.** The 4.14 OVA has no `wazuh-install-files.tar` either. The export asks for the passwords of the
  indexer user `admin` and of the Server API user `wazuh`: unless you changed them, they are the OVA's documented
  defaults, `admin` and `wazuh`.
- **The address.** Instead of the Elastic IP, give the new VM the address your agents use: stop the 4.x VM (the export
  leaves its manager stopped, also after a restart) and give its IP address to the new VM, or move the DNS name. Then
  add that address to the Wazuh 5.0.0 certificate before you upgrade the agents (step 6).
- **The Wazuh 5.0.0 OVA asks for a new password** for `wazuh-user` at the first login. Log in once at the VM's console,
  or over SSH from a terminal, and change it before you copy the tool.
- Like the AMI, the Wazuh 5.0.0 OVA enrolls its own agent as `001` (step 4), and both OVAs run in FIPS mode (see
  above). On the same machine, the notes above for the AMI apply too.

Not tested: the AWS Marketplace AMI itself (the test used an AMI built with the same 4.14.11 build).

## Ansible

Wazuh 4.x deployed with the `wazuh-ansible` 4.x playbooks, and Wazuh 5.0.0 deployed on new hosts with the
`wazuh-ansible` 5.0.0 playbooks. The steps are the ones of [Distributed deployment](./clusterized.md) (or
[All in one](./all-in-one.md)), with these differences:

1. **Deploy Wazuh 5.0.0 first,** with the 5.0.0 playbooks, from a new clone and a new inventory, as the `wazuh-ansible`
   [migration page](https://github.com/wazuh/wazuh-ansible/blob/5.0.0/docs/ref/migration.md) says. If your agents reach
   the manager through a DNS name or a load balancer, put it in `agent_san` of each manager host of the inventory
   **before the first run**, for example `manager ansible_host=... private_ip=... agent_san="['wazuh.example.com']"`.
   Adding it on a later run changes nothing: the certificates are not made again, and the playbook does not say so. See
   [Agents that reach the manager by a name](./upgrade-agents.md#agents-that-reach-the-manager-by-a-name).

2. **Let each master reach its nodes over SSH.** The Ansible key is on the control node, not on the masters. On the
   4.x master and on the Wazuh 5.0.0 master, make a key for root:

   ```bash
   sudo ssh-keygen -t ed25519 -N "" -f /root/.ssh/id_ed25519
   ```

   Then, from the control node, in each clone, authorize that master's `/root/.ssh/id_ed25519.pub` on the other hosts:

   ```bash
   ansible -i inventory.ini <the other hosts> -m ansible.posix.authorized_key -a "user=<ansible_user> key='<the master's public key>'"
   ```

   Before you run the tool, record each node's host key on that master, as [Distributed deployment, SSH](./clusterized.md#ssh)
   says. When the tool asks for the SSH access, answer the inventory's `ansible_user`, Enter for the key, and the
   inventory's `ansible_port`. On an all-in-one machine there is nothing to do.

3. **Export, on the 4.x master.** An Ansible deployment has no `wazuh-install-files.tar`. The export does not need it:
   it reads the cluster's nodes from the 4.x Server API and the indexer nodes from Filebeat's settings, and the
   indexer's admin password from Filebeat's settings, where the 4.x playbooks write it. The Server API user `wazuh`
   keeps the password the 4.x package gives it, unless your variables changed it. Then the export asks for it, once,
   at the terminal. It writes the passwords nowhere. The dashboard's address is not in any file of the master: the
   export asks for it before it stops anything, or give it after `sudo`:
   `sudo DASHBOARD4_URL=https://ADDRESS ./wazuh-migrate.sh export`. Answered "export without them", your dashboards
   are not exported (the export says so).

4. **Import, on the Wazuh 5.0.0 master.** When Wazuh 5.0.0 was deployed from a nightly or pre-release (a `source`
   other than the published packages), copy `roles/vars/artifact_urls.yaml` from your 5.0.0 clone to `/root` on the
   Wazuh 5.0.0 master first: the import then sets the agent package location before your agents come in (see
   [Agent upgrade packages](./upgrade-agents.md#agent-upgrade-packages)). When the Wazuh 5.0.0 dashboard is on a host of
   its own, the import asks for its address once, and loads your dashboards in the same run.

5. **Run your 5.0.0 playbooks again whenever you want.** They change nothing the import carried (`changed=0` on every
   host): the manager settings, the users, the agents, the enrollment password and the certificates stay. You add
   nothing to your variables for it. The `rbac_control change-password` commands of the `wazuh-ansible` migration page
   belong to its own procedure, with `wazuh-migrate-identity.py`: with this tool, the Wazuh 5.0.0 `wazuh` and
   `wazuh-internal-client` users keep the passwords of the 5.0.0 deployment, so skip them.

Also:

- **The agents' disconnection time.** The 4.x role sets `agents_disconnection_time` to `20s`. Wazuh 5.0.0 agents keep
  alive about once a minute, so with 20 seconds they would show as disconnected most of the time. The import sets a
  time under 3 minutes to the Wazuh 5.0.0 default, `15m`, and the settings report says so.
- **Archives.** The 4.x Filebeat role keeps archives off, also with `wazuh_manager_logall_json: yes`. So the 4.x
  manager writes its archives to files but the 4.x indexer has none. The export says they were written to files but
  not indexed: the tool carries only indexed archives, so they are not carried. The files stay in
  `/var/ossec/logs/archives` on the 4.x manager.
- **The names your agents dial.** `--upgrade-agents` checks each agent's name against the certificate of the Wazuh
  5.0.0 node that agent uses: the node the import gave the settings of the agent's 4.x manager. With `agent_san` as in
  step 1, nothing else is needed. If it cannot tell the node, it names the agent and asks that the Wazuh 5.0.0 master
  resolve the name (DNS, or its hosts file) to that node; it never sends an agent to another node.

## Migrating Docker and Kubernetes deployments

The tool does not migrate Wazuh in Docker or Kubernetes: there the services run in containers, and the tool needs
packages and system services on the machine. Follow the Wazuh 5.0.0 migration guide of your deployment:

- Docker: [Migrating from Wazuh 4.x](https://github.com/wazuh/wazuh-docker/blob/5.0.0/docs/ref/migration.md) in
  `wazuh-docker`.
- Kubernetes: [Migrating from Wazuh 4.x](https://github.com/wazuh/wazuh-kubernetes/blob/5.0.0/docs/ref/migration.md) in
  `wazuh-kubernetes`.

Run on a Docker host, or inside a container, the tool stops at once with one line that names this page, and changes
nothing.
