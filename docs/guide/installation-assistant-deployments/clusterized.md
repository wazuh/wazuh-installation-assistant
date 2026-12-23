# Clusterized

Install and configure the Wazuh indexer as a multi-node cluster on a 64-bit (x86_64/AMD64 or AARCH64/ARM64) architecture using the assisted installation method. The Wazuh indexer is a highly scalable full-text search engine. It offers advanced security, alerting, index management, deep performance analysis, and several other features.

> [!NOTE]
> The assistant stops if a package it needs, such as `gnupg`, is missing, and names it. Install it, or add `-id` to the installation commands of this guide to install it automatically. To install packages that are not published yet, add `-d local` and list them in `artifact_urls.yaml`, as described in [Use development packages](../../ref/getting-started/usage.md#use-development-packages).

## Wazuh indexer

### Wazuh indexer cluster installation

The installation process is divided into three stages.

  1. Initial configuration
  2. Wazuh indexer nodes installation
  3. Cluster initialization

> [!NOTE]
> You need root user privileges to run all the commands described below.

### Initial configuration

Follow these steps to configure your Wazuh deployment, create SSL certificates to encrypt communications between the Wazuh central components, and generate random passwords to secure your installation.

  1. Download the Wazuh installation assistant and the configuration file.

      ```bash
      curl -fsSO https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-install-5.0.1.sh
      curl -fsS -o config.yml https://packages.wazuh.com/production/5.x/installation-assistant/config-5.0.1.yml
      ```

      To use `pre-release` packages instead, use the following commands:

      ```bash
      curl -fsSO https://packages-staging.xdrsiem.wazuh.info/pre-release/5.x/installation-assistant/wazuh-install-5.0.1-<STAGE>.sh
      curl -fsS -o config.yml https://packages-staging.xdrsiem.wazuh.info/pre-release/5.x/installation-assistant/config-5.0.1-<STAGE>.yml
      ```

  2. Edit `./config.yml` and replace the node names and IP values with the corresponding names and IP addresses. You need to do this for all Wazuh manager, Wazuh indexer, and Wazuh dashboard nodes. Add as many node fields as needed. Use the IP addresses the nodes use to reach each other. For the Wazuh manager nodes, the first `ip` of each node is the address the other Wazuh manager nodes use to reach it, so for the master node use its address on the network between the Wazuh manager nodes. The assistant also makes the master node listen for the cluster on that address.

  For DNS-based or mixed address configurations, see [Other `config.yml` examples](../../ref/configuration/configuration-files.md#other-configyml-examples).

```yaml
nodes:
  # Wazuh indexer nodes
  indexer:
    - name: indexer
      ip: "<indexer-node-ip>"
    #- name: indexer-2
    #  ip: "<indexer-2-node-ip>"
    #- name: indexer-3
    #  ip: "<indexer-3-node-ip>"

  # Wazuh manager nodes
  # If there is more than one Wazuh manager
  # node, each one must have a node_type
  manager:
    - name: manager
      ip: "<wazuh-manager-ip>"
    #  node_type: master
    #- name: manager-2
    #  ip: "<wazuh-manager-2-ip>"
    #  node_type: worker
    #- name: manager-3
    #  ip: "<wazuh-manager-3-ip>"
    #  node_type: worker

  # Wazuh dashboard nodes
  dashboard:
    - name: dashboard
      ip: "<dashboard-node-ip>"
```

  3. On the first Wazuh indexer node, run the Wazuh installation assistant with the option `--generate-config-files` to generate the Wazuh cluster key, certificates, and passwords necessary for installation. You can find these files in `./wazuh-install-files.tar`. The root CA, its private key and the passwords stay in the `wazuh-ca` directory next to `wazuh-install-5.0.1.sh` (or in the directory set in `WAZUH_CA_DIR`). The private key is not added to the file. Back up `wazuh-ca` in a safe place: it is needed to add nodes or renew certificates later. Run the command from a directory other users cannot write to, not from `/tmp`: see [Root CA](../../ref/getting-started/usage.md#root-ca).

      ```bash
      bash wazuh-install-5.0.1.sh --generate-config-files
      ```

      If agents will connect to a Wazuh manager through a different address, such as a public IP, a NAT address, or a load balancer, add it with `-as|--agent-san <address>`. Agent enrollment tokens can only be created for an address that is in the certificate that agents check on the Wazuh manager (`remoted.pem`). See [Name the address agents dial](../../ref/getting-started/usage.md#name-the-address-agents-dial).

      ```bash
      bash wazuh-install-5.0.1.sh --generate-config-files -as <address>
      ```

      In the same way, add the address API clients use to reach the Server API with `-ap|--api-san <address>`, when it is not in the node fields. See [Name the address API clients dial](../../ref/getting-started/usage.md#name-the-address-api-clients-dial).

  4. Copy the `wazuh-install-files.tar` file and the `wazuh-install-5.0.1.sh` script to all the servers of the distributed deployment, including the Wazuh manager, the Wazuh indexer, and the Wazuh dashboard nodes. This can be done by using the `scp` utility.

      > [!NOTE]
      > The file holds the passwords generated with it. If a password is changed later, update the file before using it to add or reinstall a node. See [Security](../security.md).

### Wazuh indexer node installation

Follow these steps to install and configure a multi-node Wazuh indexer.

> [!NOTE]
> To change the index settings or the retention policies of the Wazuh indexer, read [Custom index settings and retention policies](#custom-index-settings-and-retention-policies) before you install the nodes: it changes how you run this stage.

  1. Run the Wazuh installation assistant with the option `--wazuh-indexer` and the node name to install and configure the Wazuh indexer. The node name must be the same one used in `config.yml` for the initial configuration, for example, `indexer`.

      > [!NOTE]
      > Make sure that a copy of `wazuh-install-files.tar` and `wazuh-install-5.0.1.sh`, created during the initial configuration step, is placed in your working directory.

      ```bash
      bash wazuh-install-5.0.1.sh --wazuh-indexer indexer
      ```

      To install `pre-release` packages instead, use:

      ```bash
      bash wazuh-install-5.0.1-<STAGE>.sh --wazuh-indexer indexer -d pre-release
      ```

Repeat this stage of the installation process for every Wazuh indexer node in your cluster. Then proceed with initializing your multi-node cluster in the next stage. At the end of each run, the assistant names this next step under `--- Next steps ---`: the other Wazuh indexer nodes of `config.yml`, then `--start-cluster` once.

The assistant sets the Java heap of the Wazuh indexer in `/etc/wazuh-indexer/jvm.options` before the first start: half the RAM of the node with `--wazuh-indexer`, and a quarter with `--all-in-one`, where the Wazuh manager and the Wazuh dashboard share the host. `-Xms` and `-Xmx` get the same value.

> [!NOTE]
> On hardened endpoints with the `noexec` flag on the `/tmp` directory, the Wazuh indexer needs no additional setup: the package sets `OPENSEARCH_TMPDIR=/var/lib/wazuh-indexer/tmp` in `/etc/sysconfig/wazuh-indexer` (RPM) or `/etc/default/wazuh-indexer` (DEB), so the service does not use `/tmp`. That directory must allow execution.

### Custom index settings and retention policies

This stage is optional. The Wazuh indexer package installs the `/etc/wazuh-indexer/wazuh-indexer-setup/` directory, with these files:

- `setup.yml`: the number of shards and replicas, the refresh interval, the codec and the translog durability of the Wazuh indices, and one switch for each retention (ISM) policy.
- `<policy-id>.json`: an editable copy of each default retention policy. The Wazuh indexer uses it instead of the default policy when its switch in `setup.yml` is `true`.
- `README.md`: a summary of the files.

The default values suit a single node. With three or more Wazuh indexer nodes you can, for example, spread each index over more shards and keep more replicas. As installed, every key of `setup.yml` is commented out, and the Wazuh indexer uses the default values. The keys, their default values and more examples are in [Customization](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.1/docs/ref/modules/setup/customization.md), in the Wazuh indexer documentation.

Follow these rules:

- Every Wazuh indexer node must have the same files. The node elected as cluster manager applies its own copy, and any node the assistant installs can be elected.
- The Wazuh indexer reads the files when it starts and is elected cluster manager. A change takes effect when the Wazuh indexer restarts, and only for the indices created afterwards. The indices that already exist keep their settings and their policy.
- Keep the owner and the mode of the files as the package installs them: `root` with the `wazuh-indexer` group, mode `0640` for the files and `0750` for the directory. If the Wazuh indexer cannot read them, the setup of the cluster fails and the Wazuh indices are not created.

To create the first indices with your values, place the files on every node before the Wazuh indexer cluster forms. `--wazuh-indexer` starts the Wazuh indexer right after it installs it, and the cluster forms as soon as enough nodes are running. When `config.yml` lists two or more Wazuh indexer nodes, one node alone does not form the cluster. So keep only one node running at a time until every node has the files:

  1. On each Wazuh indexer node, one after another, run `--wazuh-indexer` with the name of that node, and then stop the Wazuh indexer before you install the next node:

      ```bash
      bash wazuh-install-5.0.1.sh --wazuh-indexer indexer
      systemctl stop wazuh-indexer
      ```

  2. On the first Wazuh indexer node, edit `/etc/wazuh-indexer/wazuh-indexer-setup/setup.yml`. Remove the `#` in front of each key you want to change and set its value: the valid values are on the same line. Remove the `#` of each key in one place only: the examples at the top of the file repeat keys of the lists below them, and a key set twice makes the setup fail. To change a retention policy, also edit its `<policy-id>.json` file and set `policies.<policy-id>.custom: true`. For example, with three Wazuh indexer nodes, this spreads each events index over the three nodes and keeps two replicas of each shard:

      ```yaml
      templates.streams.events.settings.index.number_of_shards: 3
      templates.streams.events.settings.index.auto_expand_replicas: "0-2"
      ```

  3. On the first Wazuh indexer node, pack the directory, keeping the owner and the mode of the files. Copy `wazuh-indexer-setup.tar.gz` to the other Wazuh indexer nodes, for example with `scp`.

      ```bash
      tar -czpf wazuh-indexer-setup.tar.gz -C /etc/wazuh-indexer wazuh-indexer-setup
      ```

  4. On each of the other Wazuh indexer nodes, extract the file over the directory the package installed, and check the owner and the mode of the files. They belong to `root` with the `wazuh-indexer` group, with mode `-rw-r-----`. The `sha256sum` output must be the same on every node.

      ```bash
      tar -xzpf wazuh-indexer-setup.tar.gz -C /etc/wazuh-indexer
      ls -l /etc/wazuh-indexer/wazuh-indexer-setup/
      sha256sum /etc/wazuh-indexer/wazuh-indexer-setup/*
      ```

      Then remove `wazuh-indexer-setup.tar.gz` from every node.

  5. Start the Wazuh indexer on every Wazuh indexer node:

      ```bash
      systemctl start wazuh-indexer
      ```

Then continue with [Cluster initialization](#cluster-initialization). After it, check that the setup status of the Wazuh indexer is `ready`. Replace `<WAZUH_INDEXER_IP_ADDRESS>` with the IP address or DNS name of a Wazuh indexer node in `config.yml`, and enter the `WAZUH_INDEXER_ADMIN_PASSWORD` value of `/etc/wazuh-indexer/export/credentials.env` when `curl` asks for the password.

```bash
sudo curl --cacert /etc/wazuh-indexer/export/ca.pem -u admin "https://<WAZUH_INDEXER_IP_ADDRESS>:9200/.wazuh-setup-status/_doc/setup-status?filter_path=_source.status"
```

```json
{"_source":{"status":"ready"}}
```

If the status is `failed`, a file is not valid. The log of the elected cluster manager, `/var/log/wazuh-indexer/wazuh-cluster.log`, names the key or the file. Fix the files on every node and restart the nodes as described in [Change the files later](#change-the-files-later).

With one Wazuh indexer node in `config.yml`, the node forms the cluster and creates the indices with the default values as soon as `--wazuh-indexer` starts it. Edit the files and restart the Wazuh indexer: the change applies to the indices created afterwards.

#### Change the files later

To change the files of a running cluster:

  1. Copy the same files to every Wazuh indexer node, as in steps 3 and 4 above.

  2. Find the elected cluster manager. Its name is in the `node` column. Replace `<WAZUH_INDEXER_IP_ADDRESS>` with the IP address or DNS name of a Wazuh indexer node in `config.yml`, and enter the `WAZUH_INDEXER_ADMIN_PASSWORD` value of `/etc/wazuh-indexer/export/credentials.env` when `curl` asks for the password.

      ```bash
      sudo curl --cacert /etc/wazuh-indexer/export/ca.pem -u admin https://<WAZUH_INDEXER_IP_ADDRESS>:9200/_cat/cluster_manager?v
      ```

  3. Restart the Wazuh indexer nodes one at a time, the elected cluster manager last. Wait until the cluster is `green` before you restart the next one.

      ```bash
      systemctl restart wazuh-indexer
      ```

The change only applies to the indices created afterwards. To apply it to the indices that already exist, see [Applying a change to the indices that exist](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.1/docs/ref/modules/setup/customization.md#applying-a-change-to-the-indices-that-exist).

## Cluster initialization

The final stage of installing the Wazuh indexer multi-node cluster consists of running the security admin script.

Run the Wazuh installation assistant with option `--start-cluster` on any Wazuh indexer node to load the new certificates information and start the cluster.

```bash
bash wazuh-install-5.0.1.sh --start-cluster
```

> [!NOTE]
> You only have to initialize the cluster once, there is no need to run this command on every node.

When the cluster starts, the assistant names the next step: the Wazuh manager nodes, the master node first. The assistant waits up to 300 seconds for the Wazuh indexer cluster to form, and names the Wazuh indexer nodes of `config.yml` that must be running. If the time runs out, start the Wazuh indexer service on those nodes and run `--start-cluster` again. Cancelling `--start-cluster` with Ctrl+C, or a failure, leaves the Wazuh indexer installed.

### Testing the cluster installation

Verify that the Wazuh indexer installed correctly and the Wazuh indexer cluster is functioning as expected by following the steps below.

  1. Run the following command on a Wazuh indexer node to confirm that the installation is successful. Replace `<WAZUH_INDEXER_IP_ADDRESS>` with the IP address or DNS name of that node in `config.yml`. `curl` verifies the certificate with the CA published in `/etc/wazuh-indexer/export/ca.pem`, which only `root` and the `wazuh-indexer` group can read, so run it with `sudo`. When `curl` asks for the password, enter the `WAZUH_INDEXER_ADMIN_PASSWORD` value of `/etc/wazuh-indexer/export/credentials.env` on a Wazuh indexer node (`sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2-`).

      ```bash
      sudo curl --cacert /etc/wazuh-indexer/export/ca.pem -u admin https://<WAZUH_INDEXER_IP_ADDRESS>:9200
      ```

      ```json
      {
        "name" : "indexer",
        "cluster_name" : "wazuh-cluster",
        "cluster_uuid" : "095jEW-oRJSFKLz5wmo5PA",
        "version" : {
          "number" : "3.6.0",
          ...
        },
        "tagline" : "The OpenSearch Project: https://opensearch.org/"
      }
      ```

  2. Run the following command on the same node to check if the cluster is working correctly. Replace `<WAZUH_INDEXER_IP_ADDRESS>` with the IP address or DNS name of that node in `config.yml`. When `curl` asks for the password, enter the `WAZUH_INDEXER_ADMIN_PASSWORD` value of `/etc/wazuh-indexer/export/credentials.env` on a Wazuh indexer node (`sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2-`).

      ```bash
      sudo curl --cacert /etc/wazuh-indexer/export/ca.pem -u admin https://<WAZUH_INDEXER_IP_ADDRESS>:9200/_cat/nodes?v
      ```

      ```bash
      ip              heap.percent ram.percent cpu load_1m load_5m load_15m node.role node.roles                               cluster_manager name
      192.168.107.240           19          94   4    0.22    0.21     0.20 dimr      cluster_manager,data,ingest,remote_cluster_client *               indexer
      ```

## Wazuh manager

Install the Wazuh manager as a multi-node cluster on a 64-bit (x86_64/AMD64 or AARCH64/ARM64) architecture using the assisted installation method. The Wazuh manager analyzes the data received from the Wazuh agents, triggering alerts when it detects threats and anomalies.

### Wazuh manager cluster installation

  1. Run the Wazuh installation assistant with the option `--wazuh-manager` followed by the node name to install the Wazuh manager. The node name must be the same one used in `config.yml` for the initial configuration, for example, `manager`:

      > [!NOTE]
      > Make sure that a copy of `wazuh-install-files.tar` and `wazuh-install-5.0.1.sh`, created during the initial configuration step, is placed in your working directory.

        ```bash
        bash wazuh-install-5.0.1.sh --wazuh-manager manager
        ```

        To install `pre-release` packages instead, use:

        ```bash
        bash wazuh-install-5.0.1-<STAGE>.sh --wazuh-manager manager -d pre-release
        ```

Your Wazuh manager is now successfully installed, repeat this process on every Wazuh manager node, the master node first. At the end of each run, the assistant names the next step: the other Wazuh manager nodes, then the Wazuh dashboard.

In the `<cluster>` block of `/etc/wazuh-manager/wazuh-manager.conf`, the assistant sets `<bind_addr>` on each Wazuh manager node of a cluster:

- On the master node, the address of the master node in `config.yml` (its first `ip`, or its first `dns` if it has no `ip`), so the cluster port 1516 only listens on that address. A DNS name is used when, on the master node, it resolves to an address of the host other than loopback, and to no address outside the host.
- On worker nodes, `0.0.0.0`. Only the master node listens on the cluster port.

If the address of the master node in `config.yml` is not an address of the host, such as a NAT address, the master node keeps `0.0.0.0`, so the cluster still starts, and the assistant prints a warning:

```
WARNING: The address of the master node in config.yml, <ADDRESS>, is not an address of this host, so the Wazuh manager cluster listens on all IPv4 interfaces (0.0.0.0). [...]
```

In that case, on the master node, set `<bind_addr>` in the `<cluster>` block of `/etc/wazuh-manager/wazuh-manager.conf` to the address of the node on the network between the Wazuh manager nodes, and restart the Wazuh manager with `systemctl restart wazuh-manager`.

  2. On the master node, check that every Wazuh manager node is listed in the cluster:

      ```bash
      /var/wazuh-manager/bin/cluster_control -l
      ```

  3. On the master node, check that the Wazuh server API answers. Replace `<MASTER_IP>` with the IP address or DNS name of the master node in `config.yml`. `curl` verifies the certificate with the CA published in `/etc/wazuh-manager/export/ca.pem`, which only `root` can read, so run it with `sudo`. When `curl` asks for the password, enter the `WAZUH_MANAGER_API_PASSWORD` value of `/etc/wazuh-manager/export/credentials.env` (`sudo grep '^WAZUH_MANAGER_API_PASSWORD=' /etc/wazuh-manager/export/credentials.env | cut -d= -f2-`):

      ```bash
      sudo curl --cacert /etc/wazuh-manager/export/ca.pem -u wazuh -X POST "https://<MASTER_IP>:55000/security/user/authenticate?raw=true"
      ```

The Wazuh server API only runs on the master node. The Wazuh dashboard connects to the master.

## Wazuh dashboard

Install and configure the Wazuh dashboard on a 64-bit (x86_64/AMD64 or AARCH64/ARM64) architecture using the assisted installation method. Wazuh dashboard is a flexible and intuitive web interface for mining and visualizing security events and archives.

### Wazuh dashboard installation

  1. Run the Wazuh installation assistant with the option `--wazuh-dashboard` and the node name to install and configure the Wazuh dashboard. The node name must be the same one used in `config.yml` for the initial configuration, for example, `dashboard`:

      > [!NOTE]
      > Make sure that a copy of `wazuh-install-files.tar` and `wazuh-install-5.0.1.sh`, created during the initial configuration step, is placed in your working directory.

        ```bash
        bash wazuh-install-5.0.1.sh --wazuh-dashboard dashboard
        ```

      To install `pre-release` packages instead, use:

      ```bash
      bash wazuh-install-5.0.1-<STAGE>.sh --wazuh-dashboard dashboard -d pre-release
      ```

      Once the Wazuh installation is completed, the output shows the access credentials and a message that confirms that the installation was successful. There is one `You can access` line per address of the Wazuh dashboard certificate, and the line after `Password:` is the command that prints the `admin` password. Run it in the directory that holds `wazuh-install-files.tar`.

      ```bash
        INFO: Wazuh dashboard web application initialized.
        INFO: --- Summary ---
        INFO: You can access the web interface https://<WAZUH_DASHBOARD_IP_ADDRESS>:443
        INFO:     User: admin (Wazuh dashboard login and Wazuh indexer administrator)
        INFO:     Password: to read it from wazuh-install-files.tar, run:
        INFO:         sudo tar -xOf wazuh-install-files.tar wazuh-install-files/credentials.env | grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' | cut -d= -f2-
        INFO: The passwords of the other users are in wazuh-install-files/credentials.env of wazuh-install-files.tar.
        INFO: --- Next steps ---
        INFO: To enroll agents, use Deploy new agent in the Wazuh dashboard, or create an enrollment token on the Wazuh manager (the master node in a cluster):
        INFO:     sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address <WAZUH_MANAGER_ADDRESS> 2>/dev/null
        INFO: It prints only the token. Without 2>/dev/null it also prints the token details, before or after the token. If it prints nothing, run it without 2>/dev/null to see the error.
        INFO: For more information, see https://documentation.wazuh.com/5.0/installation-guide/wazuh-agent/index.html
        INFO: Installation finished.
      ```

  2. Access the Wazuh web interface with your `admin` user credentials. This is the default administrator account for the Wazuh indexer and it allows you to access the Wazuh dashboard.

- URL: `https://<WAZUH_DASHBOARD_IP_ADDRESS>`
- Username: `admin`
- Password: the `WAZUH_INDEXER_ADMIN_PASSWORD` value in the `credentials.env` file of `wazuh-install-files.tar`, or in `/etc/wazuh-indexer/export/credentials.env` of a Wazuh indexer node. The Wazuh dashboard node does not receive it.

When you access the Wazuh dashboard for the first time, the browser shows a warning message stating that the certificate was not issued by a trusted authority. An exception can be added in the advanced options of the web browser. For increased security, the `root-ca.pem` file previously generated can be imported to the certificate manager of the browser instead. Alternatively, you can configure a certificate from a trusted authority.

> [!NOTE]
> Each node only receives the passwords of the components installed on it, in the `local.env` file of each package (for example, `/etc/wazuh-indexer/local.env`). The Wazuh indexer nodes publish the indexer passwords in `/etc/wazuh-indexer/export/credentials.env`, and the Wazuh manager master node publishes the Wazuh server API passwords in `/etc/wazuh-manager/export/credentials.env`. The `wazuh-ca` directory of the node where `wazuh-install-files.tar` was generated keeps all of them. To change a password later, see [Multi-node and distributed deployments](../../ref/getting-started/usage.md#multi-node-and-distributed-deployments).
>
> Remove `wazuh-install-files.tar` from every node too: it holds the private keys and the passwords of the deployment. Keep a copy in a safe place if you plan to add nodes later, and update its passwords first if you change them, as described in [Security](../security.md).
>
> The bundle only holds the certificates of the nodes in its `config.yml`, and the root CA private key stays in the `wazuh-ca` directory of the node where it was generated: back that directory up. To add a Wazuh manager worker later, issue its certificates there, from that root CA, as described in [Add a Wazuh manager node to an existing deployment](../../ref/getting-started/usage.md#add-a-wazuh-manager-node-to-an-existing-deployment). Do not run `--generate-config-files` again to add it: it creates a new cluster key, so a node installed from the new bundle does not join the cluster.

## Next step: enroll the Wazuh agents

Agents enroll with an enrollment token created on the master node. Replace `<MANAGER_ADDRESS>` with the address agents use to reach the Wazuh manager. It must be in the certificate that agents check on the Wazuh manager (`remoted.pem`).

```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address <MANAGER_ADDRESS>
```

Then install the agent with the token in `WAZUH_ENROLLMENT_TOKEN`, for example:

```bash
sudo WAZUH_ENROLLMENT_TOKEN='<TOKEN>' WAZUH_AGENT_NAME='<NAME>' dpkg -i wazuh-agent_*.deb
```

The package does not start the agent. Start it and enable it at boot:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
```

To check the enrollment, look for `Token bootstrap: enrollment succeeded` in `/var/ossec/logs/ossec.log` on the endpoint. The agent then shows as `active` in the Wazuh server API (`GET /agents`) and in the Wazuh dashboard.

See the [Wazuh agent installation](https://github.com/wazuh/wazuh/blob/v5.0.1/docs/ref/getting-started/installation.md#agent) for the other platforms and options.

The agents connect to the Wazuh manager nodes on port 1517. Every Wazuh manager node also listens on ports 1514 and 1515 for Wazuh 4.x agents. To close them when no Wazuh agent runs 4.x, see [Close the legacy ports 1514 and 1515](../security.md#close-the-legacy-ports-1514-and-1515).
