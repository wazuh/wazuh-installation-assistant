# Configuration files

## Wazuh installation assistant

The installation assistant needs the certificates and the `config.yml` to perform distributed installations:

If you want to install a specific Wazuh component, first make sure you have the `config.yml` file downloaded.

The `config.yml` file is a YAML format configuration file that contains the name and IP of each component to be installed in the distributed installation. This file is used to generate the necessary certificates for secure communication between the different Wazuh components. For more information on how to configure this file, see the [certs-tool-usage](../getting-started/usage.md#wazuh-certs-tool) section.

The steps to perform the installation are as follows:
> **note**: If you have already configured the `config.yml` and generated the `wazuh-install-files.tar` in the installation of another Wazuh component, you can skip directly to step 4.

1. Edit the `config.yml` file with the desired configuration for each of the Wazuh components.
2. Create the necessary files for installation that will be stored in `wazuh-install-files.tar` with the following command:

    ```bash
    sudo bash wazuh-install-5.0.1.sh --generate-config-files
    # or use the short form
    sudo bash wazuh-install-5.0.1.sh -g
    ```

    Run the command from a directory other users cannot write to, not from `/tmp`: see [Root CA](../getting-started/usage.md#root-ca).

3. The `wazuh-install-files.tar` file will be necessary for the installation of each component that will be part of the distributed installation as it includes the certificates for each of the components specified in the `config.yml` file. Therefore, copy this file to each of the machines where you will install a Wazuh component.
4. Once you have the `wazuh-install-files.tar` file on the machine where you will install the component, you just need to run the installation command for the desired component:

    4.1 To install the Wazuh Manager:

    ``` bash
    sudo bash wazuh-install-5.0.1.sh --wazuh-manager <manager-node-name>
    # or use the short form
    sudo bash wazuh-install-5.0.1.sh -wm <manager-node-name>
    ```

    4.2 To install the Wazuh Indexer:

    ``` bash
    sudo bash wazuh-install-5.0.1.sh --wazuh-indexer <indexer-node-name>
    # or use the short form
    sudo bash wazuh-install-5.0.1.sh -wi <indexer-node-name>
    ```

    4.3 To install the Wazuh Dashboard:

    ``` bash
    sudo bash wazuh-install-5.0.1.sh --wazuh-dashboard <dashboard-node-name>
    # or use the short form
    sudo bash wazuh-install-5.0.1.sh -wd <dashboard-node-name>
    ```

    The node name is the `name` of the node in `config.yml`.

> **note**: The passwords of the Wazuh internal users are not defaults. `--generate-config-files` generates random passwords for each deployment and saves them in `credentials.env`, inside `wazuh-install-files.tar` and next to the root CA. In an all-in-one installation the packages generate them. To change them, use the [Wazuh passwords tool](../getting-started/usage.md#wazuh-password-tool).

`--generate-config-files` reads `config.yml` from the directory of `wazuh-install-5.0.1.sh`, and stops if `wazuh-install-files.tar` already exists there.

> **note**: The installation assistant configures each component with one address per node: the indexer `network.host`, the indexer hosts of the manager and the dashboard, and the Server API URL of the dashboard. It uses the first `ip` of the node or, when the node has no `ip`, its first `dns`. A `dns` name must resolve on every host of the deployment.

## Wazuh certs tool

The `config.yml` file is a YAML format configuration file that contains the necessary information to generate certificates for Wazuh nodes.
It is very important to ensure that the `config.yml` file is correctly configured with both the name of each node and the IP address, as they will be used to generate the corresponding certificate.

Here is the default example of how this file should be structured (using only `ip`):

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

### Other `config.yml` examples

Each node must have a unique name and at least one network identifier (`ip` or `dns`). In the case of Wazuh manager nodes, if there is more than one node, it is necessary to specify the node type (master or worker) using the `node_type` field.

A node name may only contain letters, digits, dots, dashes and underscores, must not start with a dash or a dot, and must be at most 253 characters long.

> **note**: Examples 1, 2 and 3 have nodes without `ip`. The installation assistant addresses those nodes by their first `dns`, so the names must resolve on every host (see the note in [Wazuh installation assistant](#wazuh-installation-assistant)).

#### Example 1: using only `dns` values

```yaml
nodes:
  indexer:
    - name: indexer-1
      dns: "indexer-1.example.org"

  manager:
    - name: manager-1
      dns: "manager-1.example.org"
      node_type: master
    - name: manager-2
      dns: "manager-2.example.org"
      node_type: worker

  dashboard:
    - name: dashboard-1
      dns: "dashboard.example.org"
```

#### Example 2: using only DNS lists

```yaml
nodes:
  indexer:
    - name: indexer-1
      dns:
        - "indexer-1.example.org"
        - "indexer-1.internal.local"

  manager:
    - name: manager-1
      dns:
        - "manager-1.example.org"
        - "manager-1.internal.local"
      node_type: master
    - name: manager-2
      dns:
        - "manager-2.example.org"
        - "manager-2.internal.local"
      node_type: worker

  dashboard:
    - name: dashboard-1
      dns:
        - "dashboard.example.org"
        - "dashboard.internal.local"
```

#### Example 3: combining `ip`, `dns`, and DNS lists

```yaml
nodes:
  indexer:
    - name: indexer-by-ip
      ip: "10.0.0.11"
    - name: indexer-by-dns
      dns: "indexer.example.org"
    - name: indexer-by-dns-list
      dns:
        - "indexer.example.org"
        - "indexer.internal.local"
    - name: indexer-combined
      ip: "10.0.0.12"
      dns:
        - "indexer-alt.example.org"

  manager:
    - name: manager-by-ip
      ip: "10.0.0.21"
      node_type: master
    - name: manager-combined
      ip: "10.0.0.22"
      dns: "manager.example.org"
      node_type: worker

  dashboard:
    - name: dashboard-by-dns
      dns: "dashboard.example.org"
```

#### Example 4: using an `ip` list

`ip` accepts a list as `dns` does, for a node reachable at more than one address. Every
item reaches the subject alternative name of the node's certificate. The first one is the
address the installation assistant configures the components with.

```yaml
nodes:
  indexer:
    - name: indexer-1
      ip:
        - "10.0.0.11"
        - "192.168.10.11"

  manager:
    - name: manager-1
      ip:
        - "10.0.0.21"
        - "192.168.10.21"
      node_type: master

  dashboard:
    - name: dashboard-1
      ip: "10.0.0.31"
```

#### Example 5: a load balancer that terminates TLS

The optional `load_balancer` section issues a certificate for a proxy that terminates the
agents' TLS session, signed by the same `root-ca.pem` the agents pin, so no second trust
anchor has to be placed on the endpoints. It is not a deployment node: its absence changes
nothing, and no install path requires an entry in it.

```yaml
nodes:
  indexer:
    - name: indexer-1
      ip: "10.0.0.11"

  manager:
    - name: manager-1
      ip: "10.0.0.21"
      node_type: master
    - name: manager-2
      ip: "10.0.0.22"
      node_type: worker

  dashboard:
    - name: dashboard-1
      ip: "10.0.0.31"

  load_balancer:
    - name: lb
      dns:
        - "wazuh.example.com"
      ip:
        - "203.0.113.10"
```

The installation assistant issues it with `-g|--generate-config-files` when the section is
present. The certificate and its key are in `wazuh-install-files.tar`, as
`wazuh-install-files/<name>.pem` and `wazuh-install-files/<name>-key.pem`. Install them on the
proxy: no installation option does it. With the certificates tool, issue it with `-lb`, or
with `-A`, which includes the section when it is present:

```bash
sudo bash wazuh-certs-tool-5.0.1.sh -lb
```

Use this **only when the proxy terminates TLS**. With a layer 4 passthrough load balancer
the agent's session ends at the manager, the manager's own listener certificate is what
the agent validates, and the address of the balancer belongs in the listener certificate
of every manager node instead:

```bash
sudo bash wazuh-certs-tool-5.0.1.sh -A -as wazuh.example.com
```

By default, documentation examples use only `ip` values for simplicity.

For the wazuh certs tool to detect the file, it must be located in the same path as the `wazuh-certs-tool-5.0.1.sh` script. Every option of the tool reads it, including `-a` and `-ca`.

## Wazuh passwords tool

The wazuh passwords tool does not accept configuration files for use.
