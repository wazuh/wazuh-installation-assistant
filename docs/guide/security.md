# Security

This section describes the security mechanisms used by the Wazuh installation tools and the recommended practices to keep your deployment secure.

## SSL/TLS certificates

All communication between Wazuh components (Indexer, Manager, and Dashboard) is encrypted using SSL/TLS certificates. Certificates are generated with the `wazuh-certs-tool-5.0.1.sh` script based on the node information in `config.yml`.

For DNS-based or mixed address configurations in `config.yml`, see [Other `config.yml` examples](../ref/configuration/configuration-files.md#other-configyml-examples).

The installation bundle (`wazuh-install-files.tar`) is created once with `wazuh-install-5.0.1.sh --generate-config-files`, on any host, and then distributed to each node. That host keeps the root CA and its private key in `wazuh-ca/`, next to the script. It contains:

- The root CA certificate (`root-ca.pem`)
- The passwords of the Wazuh users (`credentials.env`). Before a package is installed, the node writes in the `local.env` file of that package only the passwords it uses: `WAZUH_INDEXER_ADMIN_PASSWORD`, `WAZUH_INDEXER_KIBANASERVER_PASSWORD` and `WAZUH_INDEXER_MANAGER_PASSWORD` in `/etc/wazuh-indexer/local.env`, `WAZUH_MANAGER_API_PASSWORD`, `WAZUH_MANAGER_WUI_PASSWORD` and `WAZUH_INDEXER_MANAGER_PASSWORD` in `/etc/wazuh-manager/local.env`, and `WAZUH_INDEXER_KIBANASERVER_PASSWORD` and `WAZUH_MANAGER_WUI_PASSWORD` in `/etc/wazuh-dashboard/local.env`. The `wazuh-ca` directory of the node where the bundle was generated keeps all of them
- An admin certificate (`admin.pem` and `admin-key.pem`) for cluster security initialization
- Individual node certificates for each Wazuh Indexer, Manager, and Dashboard node
- For each Wazuh Manager node, the certificate of the agent listener (`<node>-remoted.pem` and `<node>-remoted-key.pem`), deployed as `remoted.pem` and `remoted-key.pem`
- For each Wazuh Manager node, the certificate of the Server API (`<node>-apid.pem` and `<node>-apid-key.pem`), deployed as `apid.pem` and `apid-key.pem`
- The `config.yml` the bundle was generated from
- When `config.yml` has more than one Wazuh Manager node, the cluster key (`clusterkey`)

The Wazuh manager package creates its own CA and issues its certificates when it is installed without them, as in an all-in-one installation. In a distributed deployment the node receives them in the bundle instead, and the Wazuh manager does not start until `remoted.pem` and `remoted-key.pem` are present in `/etc/wazuh-manager/certs`. That pair is served by `wazuh-manager-remoted` on port 1517 and reused by `wazuh-manager-authd` on port 1515, the legacy enrollment port, so agents can verify the manager they dial by pinning `root-ca.pem`. `<node>-remoted.pem` is a chain: the leaf followed by the root CA, and its `notBefore` is backdated one day so an agent whose clock lags does not reject a freshly issued certificate. The daemons open the listener pair, like the indexer CA (`indexer-ca.pem`), after dropping privileges, so they read it through the `wazuh-manager` group: every PEM in `certs/` is owned by `root:wazuh-manager` with mode `640`. The Wazuh manager refuses to start when a certificate is owned by another user, such as `wazuh-manager`. The Server API pair, `apid.pem` and `apid-key.pem`, has the same profile, owner and mode, and is served by `wazuh-manager-apid` on port 55000. The Wazuh manager does not self-sign it: when the pair is missing, the Wazuh manager does not start.

The root CA private key (`root-ca.key`) is not in the bundle: it stays in the `wazuh-ca` directory of the node where the bundle was generated. This directory is next to `wazuh-install-5.0.1.sh`, or in the directory set in the `WAZUH_CA_DIR` environment variable. It also keeps the passwords (`credentials.env`), so running `--generate-config-files` again reuses the same CA and passwords to add Wazuh indexer or Wazuh dashboard nodes. It also generates a new cluster key, so do not use it to add Wazuh manager nodes: see [Add a Wazuh manager node to an existing deployment](../ref/getting-started/usage.md#add-a-wazuh-manager-node-to-an-existing-deployment). Anyone holding the key can issue a certificate with `CN=admin`, which the Wazuh indexer accepts as its superuser without a password, and a certificate issued that way cannot be revoked. Keeping it on one node, instead of on every node, limits that exposure to a single host. Back up the `wazuh-ca` directory of that node in a safe place: the key is only needed to add nodes or renew certificates with `wazuh-certs-tool-5.0.1.sh`.

The passwords in the bundle are the ones generated with it. After a password is changed with `wazuh-passwords-tool-5.0.1.sh`, the bundle no longer matches the deployment: a node installed or reinstalled from it gets the previous password and cannot connect. Before adding or reinstalling a node, update `credentials.env` inside the bundle with the current passwords (and `credentials.env` in the `wazuh-ca` directory, so a new bundle gets them too), or install the node and then write the current passwords into its keystores as described in [Multi-node and distributed deployments](../ref/getting-started/usage.md#multi-node-and-distributed-deployments). Keep in mind what removing a component with `-u|--uninstall` does: it deletes the configuration directory of that package (`/etc/wazuh-indexer`, `/etc/wazuh-manager` or `/etc/wazuh-dashboard`), with its `local.env`, `ca/`, `certs/` and `export/`. The `wazuh-ca` directory is not removed. If the deployment no longer needs it to add nodes or renew certificates, remove it by hand.

`-u|--uninstall` is not the same as removing the packages with `apt remove` or `rpm -e`. Removing the Wazuh manager package with `dpkg --remove` or `rpm -e` keeps `.save` copies of its credentials in `/etc/wazuh-manager`, among them `ca/root-ca.key.save` and `local.env.save`. The Wazuh manager never reads them: delete them by hand when you no longer need them. See [Uninstalling the Wazuh manager](https://github.com/wazuh/wazuh/blob/v5.0.1/docs/ref/uninstall.md).

Certificate files are stored in the following paths on each node:

| Component | Certificate path |
| ----------- | ------------------ |
| Wazuh Indexer | `/etc/wazuh-indexer/certs/` |
| Wazuh Dashboard | `/etc/wazuh-dashboard/certs/` |
| Wazuh Manager | `/etc/wazuh-manager/certs/` |

## Password management

There are no default passwords. The Wazuh packages generate random passwords for the internal Wazuh users when they are installed, or use the ones in `wazuh-install-files.tar` in a distributed deployment. The Wazuh indexer publishes the passwords of its users in `/etc/wazuh-indexer/export/credentials.env`, and the Wazuh manager master node publishes the passwords of the API users in `/etc/wazuh-manager/export/credentials.env`. Both files are owned by root. The values given before the install are in the `local.env` file of each package (root, mode `0600`).

To change all passwords at once, use the `--change-all` option. See the [Change all passwords](../ref/getting-started/usage.md#change-all-passwords) section for details.

```bash
bash wazuh-passwords-tool-5.0.1.sh --change-all
```

To change a specific user's password, reading the new one from the standard input so it never shows up in the process list:

```bash
bash wazuh-passwords-tool-5.0.1.sh -u <USER> -p
```

`<USER>` is a Wazuh indexer user (`admin`, `kibanaserver`, `wazuh-manager`) or a Wazuh API user (`wazuh`, `wazuh-internal-client`). The Wazuh API passwords are changed with `rbac_control`, so no admin credentials are needed. Without `-p`, a random password is generated.

The tool never prints a password. A new password is saved in every credential file of the host that holds that user: the `export/credentials.env` file of the package that owns the user, the `local.env` file of each package that uses it, and the `credentials.env` file that `--generate-config-files` keeps in `wazuh-ca/` when the tool runs next to it. See [Where the new passwords are saved](../ref/configuration/command-line-options.md#where-the-new-passwords-are-saved).

Passwords for internal users are stored hashed in `/etc/wazuh-indexer/wazuh-indexer-security/internal_users.yml`.

### Change the passwords of a step-by-step deployment

A deployment installed step by step does not need the Wazuh installation assistant to change a password: the Wazuh packages ship the tools.

- **Wazuh indexer users** (`admin`, `kibanaserver`, `wazuh-manager`): on a Wazuh indexer node, run the passwords tool that ships with the package. It reads the new password from the standard input:

    ```bash
    /usr/share/wazuh-indexer/tools/wazuh-passwords-tool.sh -u <USER> -p
    ```

- **Wazuh server API users** (`wazuh`, `wazuh-internal-client`): run `rbac_control` on any Wazuh manager node. The change always applies to the `rbac.db` of the master node, the one the Server API reads; run on a worker, it is forwarded to the master:

    ```bash
    /var/wazuh-manager/bin/rbac_control change-password
    ```

    The cluster does not synchronize `rbac.db`. A node promoted to master later serves its own database, with the passwords it was installed with, so change them again on it after the promotion.

    `rbac_control` does not update `/etc/wazuh-manager/export/credentials.env`, which keeps the previous value. The Wazuh dashboard on the same host and a later reinstallation read that file. Edit the key there, or change the password with `wazuh-passwords-tool-5.0.1.sh`, which updates the credential files of the host.

- **The nodes that use the changed password** keep the previous one in their keystores until you update them and restart the service:
  - After changing `wazuh-manager`, on every Wazuh manager node, as described in [Update the Wazuh manager nodes](../ref/getting-started/usage.md#update-the-wazuh-manager-nodes).
  - After changing `kibanaserver` or `wazuh-internal-client`, on every Wazuh dashboard node (keystore entries `opensearch.password` and `wazuh_core.hosts.default.password`), as described in [Update the Wazuh dashboard nodes](../ref/getting-started/usage.md#update-the-wazuh-dashboard-nodes).

## Network exposure

The Wazuh installation assistant keeps the network settings of the Wazuh manager as the package sets them, with two exceptions:

- On an all-in-one installation without `-ap|--api-san`, the Wazuh server API listens only on the local host.
- In a cluster of more than one Wazuh manager node, the master node listens on the cluster port 1516 on its address in `config.yml`, so the worker nodes can reach it. If that address is not an address of the host, such as a NAT address, it listens on all IPv4 interfaces (`0.0.0.0`) and the assistant prints a warning. Worker nodes do not listen on the cluster port. The package sets it to `127.0.0.1`.

After the installation, the Wazuh manager listens on these ports:

| Port | Service | Listens on | Used by |
| ---- | ------- | ---------- | ------- |
| 1517/tcp | Agent enrollment and connection (HTTPS) | All IPv4 interfaces (`0.0.0.0`) | Wazuh 5.x agents |
| 1514/tcp | Legacy agent connection | All IPv4 interfaces (`0.0.0.0`) | Wazuh 4.x agents |
| 1515/tcp | Legacy agent enrollment | All IPv4 interfaces (`0.0.0.0`) | Wazuh 4.x agents |
| 1516/tcp | Wazuh manager cluster | `127.0.0.1`. In a cluster of more than one Wazuh manager node, the address of the master node in `config.yml`, or all IPv4 interfaces (`0.0.0.0`) if it is not an address of the host. Worker nodes do not listen on it | Other Wazuh manager nodes |
| 55000/tcp | Wazuh server API | All IPv4 and IPv6 interfaces (`0.0.0.0` and `::`). On an all-in-one installation without `-ap\|--api-san`, only `127.0.0.1` and `::1` | Wazuh dashboard, and any tool that calls the API |

If your deployment does not need some of them, you can close them as described below. The full list of ports is in [Required ports](../ref/getting-started/requirements.md#required-ports).

### Close the legacy ports 1514 and 1515

The Wazuh manager package enables the legacy listener (`<remote><legacy><enabled>yes</enabled>`) so Wazuh 4.x agents can connect, enroll and be upgraded remotely. Wazuh 5.x agents only use port 1517. Keep the legacy listener while any Wazuh agent still runs 4.x. When none does, disable it on every Wazuh manager node:

1. In `/etc/wazuh-manager/wazuh-manager.conf`, set `enabled` to `no` in the `legacy` block of `remote`:

    ```xml
    <legacy>
      <enabled>no</enabled>
      ...
    </legacy>
    ```

2. Restart the Wazuh manager:

    ```bash
    sudo systemctl restart wazuh-manager
    ```

    Port 1515 closes with port 1514, unless `<auth><legacy_enrollment>` is set to `yes` in the same file.

3. Check that only port 1517 is open. `/var/wazuh-manager/logs/wazuh-manager.log` shows `Legacy listener disabled (remote.legacy.enabled is false)`.

    ```bash
    sudo ss -tlnp | grep -E ':(1514|1515|1517)\b'
    ```

Then close ports 1514 and 1515 in the firewall. See [Retiring the legacy channel](https://github.com/wazuh/wazuh/blob/v5.0.1/docs/guide/migration/agent-manager-protocol.md#retiring-the-legacy-channel).

### The Wazuh server API on an all-in-one installation

The Wazuh manager package makes the Wazuh server API listen on port 55000 of all network interfaces (`0.0.0.0` and `::`). On an all-in-one installation, its only client is the Wazuh dashboard on the same host, which reaches it at `https://localhost:55000` (`wazuh_core.hosts` in `/etc/wazuh-dashboard/opensearch_dashboards.yml`). So the Wazuh installation assistant makes it listen only on the local host, as it does with the Wazuh indexer. It replaces the commented line `# host: ['0.0.0.0', '::']` of `/var/wazuh-manager/api/configuration/api.yaml` with:

```yaml
host: ['127.0.0.1', '::1']
```

Other hosts cannot reach the API, so scripts and integrations that call it must run on this host. To check it, run:

```bash
sudo ss -tlnp | grep ':55000'
```

If other hosts must call the API, pass `-ap|--api-san` with the address they use when you install the all-in-one. The assistant adds it to the certificate of the API and leaves `api.yaml` as the package ships it, so the API listens on all network interfaces. See [Name the address API clients dial](../ref/getting-started/usage.md#name-the-address-api-clients-dial).

To reach the API from other hosts after the installation, comment out the `host` line again, which restores the default of the package, or set it to the addresses the API must listen on. Then restart the Wazuh manager:

```bash
sudo systemctl restart wazuh-manager
```

Open port 55000 in the firewall only to the hosts that need it. If they reach the API at an address the certificate does not name, see [Name the address API clients dial](../ref/getting-started/usage.md#name-the-address-api-clients-dial).

In a distributed deployment, the Wazuh server API keeps the default of the package, because the Wazuh dashboard reaches the master node from another host. The Wazuh manager package keeps `api.yaml` when it is upgraded. See the [`host` option](https://github.com/wazuh/wazuh/blob/v5.0.1/docs/ref/modules/server-api/configuration.md#host) of the Wazuh server API.

## Least privilege

- Run installation scripts with `sudo` or as root only when required.
- Restrict read access to certificate files and the `wazuh-install-files.tar` archive.
- After installation, remove the `wazuh-install-files.tar` file from every node, as it contains private keys and the passwords of the Wazuh users.
- Do not give other users read access to the `local.env` and `export/credentials.env` files. Do not delete them either: each package reads its passwords from its `local.env`, and on a host with more than one component the Wazuh manager and the Wazuh dashboard read theirs from the `export/credentials.env` of the Wazuh indexer and the Wazuh manager when their `local.env` does not hold them. The passwords tool also updates them.

## Recommendations

- Keep the root CA private key only in the `wazuh-ca` directory of the node where it was generated, and back it up.
- Run `wazuh-install-5.0.1.sh --generate-config-files` and `wazuh-certs-tool-5.0.1.sh` from a directory other users cannot write to, such as `/root` or your home directory. Never run them from `/tmp`, `/var/tmp` or `/dev/shm`: there, another user can create `wazuh-ca` first. The tools stop when `wazuh-ca`, the root CA or `credentials.env` is not owned by root: if you did not create that directory, remove it instead of changing its owner. See [Root CA](../ref/getting-started/usage.md#root-ca).
- Keep all Wazuh components updated to receive security patches.
- Store certificates and backups in secure, access-controlled locations.
- Rotate certificates and passwords periodically.
