# Offline install using the installation assistant

> [!NOTE]
> Each Wazuh indexer package ships a snapshot of the ruleset, IoCs and vulnerabilities content, and loads it on its first start without Internet access, so vulnerability detection works offline. The load continues after the installation assistant finishes and takes from a few minutes to about 20, depending on the hardware; until it ends, an offline update request is answered with `409` (`A content update is already in progress.`). The content is as recent as the package. To update it later, see [Offline content updates](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.1/docs/ref/modules/content-manager/offline-update.md).

## Single-node offline installation

Install and configure the single-node server on a 64-bit (**x86_64/AMD64** or **AARCH64/ARM64**) architecture with the aid of the Wazuh assisted installation method.

### Prerequisites

> **Note:** You need root user privileges to run all the commands described below. Please make sure that a copy of the `wazuh-offline.tar.gz` file, created during the initial configuration step, is placed in your working directory.

> **Note:** On Red Hat Enterprise Linux hosts registered with `subscription-manager`, or using RHUI on a cloud provider, the `dnf` plugins of those services try to reach the internet on every `yum` call. Without internet access each call waits about two minutes, so each Wazuh package that `--offline-installation` installs waits that long before it installs. Disable the plugin on the offline host before the installation, for example by setting `enabled=0` in `/etc/dnf/plugins/subscription-manager.conf`.

#### Required dependencies

The following dependencies must be installed on the Wazuh single node:

**RPM-based systems:**

- coreutils
- curl
- diffutils
- findutils
- gawk
- gnupg2
- grep
- hostname
- iproute
- libcap
- openssl
- procps-ng
- sed
- systemd
- tar
- util-linux

**DEB-based systems:**

- adduser
- coreutils
- curl
- debconf
- diffutils
- gawk
- gnupg
- grep
- hostname
- iproute2
- libcap2-bin
- openssl
- procps
- sed
- systemd
- tar
- util-linux

#### Files needed

For the single-node offline installation, you need to have the following files in your working directory:

- `wazuh-offline.tar.gz`
- `wazuh-install-5.0.1.sh`

### Installation

To perform the offline installation with the `--offline-installation` flag of Wazuh manager on a single-node using the assisted method, run:

```bash
bash wazuh-install-5.0.1.sh --offline-installation -a
```

Once the assistant finishes the installation, the output shows the access credentials and a message that confirms that the installation was successful. There is one `You can access` line per address of the Wazuh dashboard certificate. In an interactive terminal, the `Password:` line shows the `admin` password, followed by the command that prints it again. The password is not written to `/var/log/wazuh-install.log`, and when the output is redirected, as with cloud-init or CI, only the command is shown.

```shell
INFO: Wazuh dashboard web application initialized.
INFO: --- Summary ---
INFO: You can access the web interface https://<WAZUH_DASHBOARD_IP_ADDRESS>:443
INFO:     User: admin (Wazuh dashboard login and Wazuh indexer administrator)
INFO:     Password: <ADMIN_PASSWORD>
INFO:     To read the password again, run:
INFO:         sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2-
INFO: The passwords of the other users are in /etc/wazuh-indexer/export/credentials.env and /etc/wazuh-manager/export/credentials.env.
INFO: --- Next steps ---
INFO: To enroll agents, copy the Wazuh agent package to the endpoint, with GPG-KEY-WAZUH of wazuh-offline.tar.gz for an RPM package, and install it with an enrollment token. Create one on this server:
INFO:     sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address <WAZUH_MANAGER_ADDRESS> 2>/dev/null
INFO: It prints only the token. Without 2>/dev/null it also prints the token details, before or after the token. If it prints nothing, run it without 2>/dev/null to see the error.
INFO: On the endpoint, install the package with the token and start the agent:
INFO:     sudo WAZUH_ENROLLMENT_TOKEN='<TOKEN>' dpkg -i wazuh-agent_*.deb
INFO:     sudo rpm --import GPG-KEY-WAZUH && sudo WAZUH_ENROLLMENT_TOKEN='<TOKEN>' rpm -ivh wazuh-agent-*.rpm
INFO:     sudo systemctl enable --now wazuh-agent
INFO: For more information, see https://documentation.wazuh.com/5.0/deployment-options/offline-installation/index.html
INFO: Installation finished.
```

### Disabling the scheduled content synchronization

Disable the scheduled synchronization of the Wazuh indexer content, which needs Internet access. Offline, it runs every hour, tries to reach Wazuh CTI for about 30 minutes and logs `WARN` and `ERROR` lines in `/var/log/wazuh-indexer/wazuh-cluster.log`. Instead, you update the content on demand, as described in [Offline content updates](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.1/docs/ref/modules/content-manager/offline-update.md).

The settings are dynamic, so you apply them with one request, with no restart. Enter the `WAZUH_INDEXER_ADMIN_PASSWORD` value of `/etc/wazuh-indexer/export/credentials.env` when `curl` asks for the password. The `plugins.content_manager.telemetry.enabled` line is optional: it stops the daily update check, which also needs Internet access. To keep that check, remove the line.

```bash
sudo curl --cacert /etc/wazuh-indexer/export/ca.pem -u admin -X PUT "https://127.0.0.1:9200/_cluster/settings" -H 'Content-Type: application/json' -d '
{
  "persistent": {
    "plugins.content_manager.telemetry.enabled": false,
    "plugins.content_manager.catalog.update_on_schedule": false
  }
}'
```

The output starts with `{"acknowledged":true`.

Do not set `plugins.content_manager.catalog.update_on_start` to `false` in `/etc/wazuh-indexer/opensearch.yml`: the content update at start is what loads the snapshots shipped in the package. Without it, the Wazuh indexer ends with no rules, decoders or CVE documents, and logs no error.

The content update that ran when the Wazuh indexer started is not stopped by these settings. It still tries to reach Wazuh CTI for about 30 minutes after the start and logs `WARN` and `ERROR` lines. They are expected, and they do not affect the content loaded from the snapshots. It ends with `Immediate retry also failed; waiting for the next scheduled run.`, and no scheduled synchronization follows. For more information, see [Offline installations](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.1/docs/ref/modules/content-manager/configuration.md#offline-installations) and [Disabling automatic updates](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.1/docs/ref/modules/content-manager/configuration.md#disabling-automatic-updates) in the Content Manager documentation.

### Accessing the Wazuh Dashboard

You now have installed and configured Wazuh.

Access the Wazuh web interface with your admin user credentials. This is the default administrator account for the Wazuh indexer and it allows you to access the Wazuh dashboard.

- **URL:** `https://<WAZUH_DASHBOARD_IP_ADDRESS>:443`
- **Username:** `admin`
- **Password:** the `WAZUH_INDEXER_ADMIN_PASSWORD` value in `/etc/wazuh-indexer/export/credentials.env`

---

## Multi-node offline installation

> **Note:** You need root user privileges to run all the commands described below. Please make sure that a copy of the `wazuh-install-files.tar` and `wazuh-offline.tar.gz` files, created during the initial configuration step, is placed in the working directory of every node.

> **Note:** On Red Hat Enterprise Linux hosts registered with `subscription-manager`, or using RHUI on a cloud provider, the `dnf` plugins of those services try to reach the internet on every `yum` call. Without internet access each call waits about two minutes, so each Wazuh package that `--offline-installation` installs waits that long before it installs. Disable the plugin on the offline host before the installation, for example by setting `enabled=0` in `/etc/dnf/plugins/subscription-manager.conf`.

### Installing the Wazuh indexer

Install and configure the Wazuh indexer nodes on a 64-bit (**x86_64/AMD64** or **AARCH64/ARM64**) architecture.

#### Required dependencies

The following dependencies must be installed on the Wazuh indexer nodes, besides the prerequisites of [Offline download packages](../offline-download-packages/offline-download-packages.md#prerequisites):

**RPM-based systems:**

- coreutils
- curl
- diffutils
- gawk
- grep
- hostname
- iproute
- openssl
- procps-ng
- sed
- systemd
- tar
- util-linux

**DEB-based systems:**

- adduser
- coreutils
- curl
- debconf
- diffutils
- gawk
- grep
- iproute2
- openssl
- procps
- sed
- systemd
- tar

#### Installation Steps

1. Run the multi-node assisted method with the `--offline-installation` flag to perform an offline installation. Use the option `--wazuh-indexer` and the node name to install and configure the Wazuh indexer. The node name must be the same one used in `config.yml` for the initial configuration, for example, `indexer`.

    For DNS-based or mixed address configurations, see [Other `config.yml` examples](../../ref/configuration/configuration-files.md#other-configyml-examples).

    ```bash
    bash wazuh-install-5.0.1.sh --offline-installation --wazuh-indexer indexer
    ```

    Repeat this step for every Wazuh indexer node in your cluster. Then proceed with initializing your multi-node cluster in the next step. At the end of each run, the assistant names this next step under `--- Next steps ---`: the other Wazuh indexer nodes of `config.yml`, then `--start-cluster` once. Its commands use the short options, such as `-of` for `--offline-installation`.

    To change the index settings or the retention policies of the Wazuh indexer, follow [Custom index settings and retention policies](../installation-assistant-deployments/clusterized.md#custom-index-settings-and-retention-policies) while you install the nodes, adding `--offline-installation` to the assistant commands.

2. Run the Wazuh assisted installation option `--start-cluster` on any Wazuh indexer node to load the new certificates information and start the cluster.

    ```bash
    bash wazuh-install-5.0.1.sh --offline-installation --start-cluster
    ```

    > **Note:** You only have to initialize the cluster once. There is no need to run this command on every node.

    When the cluster starts, the assistant names the next step: the Wazuh manager nodes, the master node first. The assistant waits up to 300 seconds for the Wazuh indexer cluster to form, and names the Wazuh indexer nodes of `config.yml` that must be running. If the time runs out, start the Wazuh indexer service on those nodes and run `--start-cluster` again. Cancelling `--start-cluster` with Ctrl+C, or a failure, leaves the Wazuh indexer installed.

### Testing the cluster installation

1. Run the following command on a Wazuh indexer node to confirm that the installation is successful. Replace `<WAZUH_INDEXER_IP_ADDRESS>` with the IP address or DNS name of that node in `config.yml`. `curl` verifies the certificate with the CA published in `/etc/wazuh-indexer/export/ca.pem`, which only `root` and the `wazuh-indexer` group can read, so run it with `sudo`. When `curl` asks for the password, enter the `WAZUH_INDEXER_ADMIN_PASSWORD` value of `/etc/wazuh-indexer/export/credentials.env` on a Wazuh indexer node (`sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2-`).

    ```bash
    sudo curl --cacert /etc/wazuh-indexer/export/ca.pem -u admin https://<WAZUH_INDEXER_IP_ADDRESS>:9200
    ```

    **Output example:**

```json
    {
    "name" : "indexer",
    "cluster_name" : "wazuh-cluster",
    "cluster_uuid" : "095jEW-oRJSFKLz5wmo5PA",
    "version" : {
        "distribution" : "opensearch",
        "number" : "3.6.0",
        ...
    },
    "tagline" : "The OpenSearch Project: https://opensearch.org/"
    }
```

2. Verify that the cluster is running correctly. Replace `<WAZUH_INDEXER_IP_ADDRESS>` in the following command with the IP address or DNS name of the same node, then execute it there. When `curl` asks for the password, enter the `WAZUH_INDEXER_ADMIN_PASSWORD` value of `/etc/wazuh-indexer/export/credentials.env` on a Wazuh indexer node (`sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2-`).

    ```bash
    sudo curl --cacert /etc/wazuh-indexer/export/ca.pem -u admin https://<WAZUH_INDEXER_IP_ADDRESS>:9200/_cat/nodes?v
    ```

### Disabling the scheduled content synchronization

Disable the scheduled synchronization of the Wazuh indexer content, which needs Internet access. Offline, it runs every hour, tries to reach Wazuh CTI for about 30 minutes and logs `WARN` and `ERROR` lines in `/var/log/wazuh-indexer/wazuh-cluster.log`. Instead, you update the content on demand, as described in [Offline content updates](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.1/docs/ref/modules/content-manager/offline-update.md).

The settings are dynamic, so you apply them with one request on any Wazuh indexer node, with no restart. The cluster stores them and applies them to every Wazuh indexer node at once. Replace `<WAZUH_INDEXER_IP_ADDRESS>` with the IP address or DNS name of that node in `config.yml`. Enter the `WAZUH_INDEXER_ADMIN_PASSWORD` value of `/etc/wazuh-indexer/export/credentials.env` when `curl` asks for the password. The `plugins.content_manager.telemetry.enabled` line is optional: it stops the daily update check, which also needs Internet access. To keep that check, remove the line.

```bash
sudo curl --cacert /etc/wazuh-indexer/export/ca.pem -u admin -X PUT "https://<WAZUH_INDEXER_IP_ADDRESS>:9200/_cluster/settings" -H 'Content-Type: application/json' -d '
{
  "persistent": {
    "plugins.content_manager.telemetry.enabled": false,
    "plugins.content_manager.catalog.update_on_schedule": false
  }
}'
```

The output starts with `{"acknowledged":true`.

Do not set `plugins.content_manager.catalog.update_on_start` to `false` in `/etc/wazuh-indexer/opensearch.yml`: the content update at start is what loads the snapshots shipped in the package. Without it, the Wazuh indexer ends with no rules, decoders or CVE documents, and logs no error.

The content update that ran when the Wazuh indexer started is not stopped by these settings. It still tries to reach Wazuh CTI for about 30 minutes after the start and logs `WARN` and `ERROR` lines. They are expected, and they do not affect the content loaded from the snapshots. It ends with `Immediate retry also failed; waiting for the next scheduled run.`, and no scheduled synchronization follows. For more information, see [Offline installations](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.1/docs/ref/modules/content-manager/configuration.md#offline-installations) and [Disabling automatic updates](https://github.com/wazuh/wazuh-indexer-plugins/blob/v5.0.1/docs/ref/modules/content-manager/configuration.md#disabling-automatic-updates) in the Content Manager documentation.

### Installing the Wazuh manager

#### Required dependencies

The following dependencies must be installed on the Wazuh manager nodes, besides the prerequisites of [Offline download packages](../offline-download-packages/offline-download-packages.md#prerequisites):

**RPM-based systems:**

- coreutils
- curl
- diffutils
- findutils
- gawk
- grep
- hostname
- iproute
- openssl
- procps-ng
- sed
- systemd
- tar
- util-linux

**DEB-based systems:**

- coreutils
- curl
- diffutils
- gawk
- gnupg
- grep
- hostname
- iproute2
- openssl
- procps
- sed
- systemd
- tar
- util-linux

#### Installation Steps

Run the assisted method with `--offline-installation` to perform an offline installation. Use the option `--wazuh-manager` followed by the node name to install the Wazuh manager. The node name must be the same one used in `config.yml` for the initial configuration, for example, `manager`.

```bash
bash wazuh-install-5.0.1.sh --offline-installation --wazuh-manager manager
```

Your Wazuh manager is now successfully installed. Repeat this step on every Wazuh manager node, the master node first. At the end of each run, the assistant names the next step: the other Wazuh manager nodes, then the Wazuh dashboard.

In the `<cluster>` block of `/etc/wazuh-manager/wazuh-manager.conf`, the assistant sets `<bind_addr>` on each Wazuh manager node of a cluster:

- On the master node, the address of the master node in `config.yml` (its first `ip`, or its first `dns` if it has no `ip`), so the cluster port 1516 only listens on that address. A DNS name is used when, on the master node, it resolves to an address of the host other than loopback, and to no address outside the host.
- On worker nodes, `0.0.0.0`. Only the master node listens on the cluster port.

If the address of the master node in `config.yml` is not an address of the host, such as a NAT address, the master node keeps `0.0.0.0`, so the cluster still starts, and the assistant prints a warning:

```
WARNING: The address of the master node in config.yml, <ADDRESS>, is not an address of this host, so the Wazuh manager cluster listens on all IPv4 interfaces (0.0.0.0). [...]
```

In that case, on the master node, set `<bind_addr>` in the `<cluster>` block of `/etc/wazuh-manager/wazuh-manager.conf` to the address of the node on the network between the Wazuh manager nodes, and restart the Wazuh manager with `systemctl restart wazuh-manager`.

### Installing the Wazuh dashboard

#### Required dependencies

The following dependencies must be installed on the Wazuh dashboard node, besides the prerequisites of [Offline download packages](../offline-download-packages/offline-download-packages.md#prerequisites):

**RPM-based systems:**

- coreutils
- curl
- diffutils
- gawk
- grep
- libcap
- openssl
- procps-ng
- sed
- systemd
- tar
- util-linux

**DEB-based systems:**

- coreutils
- curl
- diffutils
- gawk
- grep
- libcap2-bin
- openssl
- procps
- sed
- systemd
- tar

#### Installation Steps

1. Run the assisted method with `--offline-installation` to perform an offline installation. Use the option `--wazuh-dashboard` and the node name to install and configure the Wazuh dashboard. The node name must be the same one used in `config.yml` for the initial configuration, for example, `dashboard`.

    ```bash
    bash wazuh-install-5.0.1.sh --offline-installation --wazuh-dashboard dashboard
    ```

The TCP port for the Wazuh web user interface (dashboard) is 443.

#### Installation Summary

Once the assistant finishes the installation, the output shows the access credentials and a message that confirms that the installation was successful. There is one `You can access` line per address of the Wazuh dashboard certificate, and the line after `Password:` is the command that prints the `admin` password.

```shell
INFO: Wazuh dashboard web application initialized.
INFO: --- Summary ---
INFO: You can access the web interface https://<WAZUH_DASHBOARD_IP_ADDRESS>:443
INFO:     User: admin (Wazuh dashboard login and Wazuh indexer administrator)
INFO:     Password: to read it from wazuh-install-files.tar, run:
INFO:         sudo tar -xOf wazuh-install-files.tar wazuh-install-files/credentials.env | grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' | cut -d= -f2-
INFO: The passwords of the other users are in wazuh-install-files/credentials.env of wazuh-install-files.tar.
INFO: --- Next steps ---
INFO: To enroll agents, copy the Wazuh agent package to the endpoint, with GPG-KEY-WAZUH of wazuh-offline.tar.gz for an RPM package, and install it with an enrollment token. Create one on the Wazuh manager (the master node in a cluster):
INFO:     sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address <WAZUH_MANAGER_ADDRESS> 2>/dev/null
INFO: It prints only the token. Without 2>/dev/null it also prints the token details, before or after the token. If it prints nothing, run it without 2>/dev/null to see the error.
INFO: On the endpoint, install the package with the token and start the agent:
INFO:     sudo WAZUH_ENROLLMENT_TOKEN='<TOKEN>' dpkg -i wazuh-agent_*.deb
INFO:     sudo rpm --import GPG-KEY-WAZUH && sudo WAZUH_ENROLLMENT_TOKEN='<TOKEN>' rpm -ivh wazuh-agent-*.rpm
INFO:     sudo systemctl enable --now wazuh-agent
INFO: For more information, see https://documentation.wazuh.com/5.0/deployment-options/offline-installation/index.html
INFO: Installation finished.
```

### Accessing the Wazuh Dashboard

You now have installed and configured Wazuh.

Access the Wazuh web interface with your admin user credentials. This is the default administrator account for the Wazuh indexer and it allows you to access the Wazuh dashboard.

- **URL:** `https://<WAZUH_DASHBOARD_IP_ADDRESS>`
- **Username:** `admin`
- **Password:** the `WAZUH_INDEXER_ADMIN_PASSWORD` value in `wazuh-install-files/credentials.env` of `wazuh-install-files.tar`

#### Certificate Notice

When you access the Wazuh dashboard for the first time, the browser shows a warning message stating that the certificate was not issued by a trusted authority. An exception can be added in the advanced options of the web browser. For increased security, the `root-ca.pem` file previously generated can be imported to the certificate manager of the browser instead. Alternatively, a certificate from a trusted authority can be configured.
