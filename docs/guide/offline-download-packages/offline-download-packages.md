# Offline download packages

## Prerequisites

There are some packages that need to be installed in the target system where the offline installation will be done. These are:

- `curl`
- `tar`
- `openssl`
- `gnupg` (`gnupg2` on RPM-based systems)
- `libcap2-bin` (`libcap` on RPM-based systems), which provides `setcap`

Each Wazuh component also needs other packages. See the required dependencies in [Offline install using the installation assistant](../offline-installation-assistant-deployments/offline-assisted-install.md).

If any is missing, the installation assistant checks all of them first and then names every missing package in a single error, with the commands to download them and install them. Download them on a host with Internet access and the same operating system version and architecture as the target system, with their dependencies: the packages alone fail to install when the target system lacks one of their dependencies or has an older version of it. For example, for `curl` and `libcap2-bin` on a DEB-based system:

```bash
sudo apt-get update && apt-get download $(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances curl libcap2-bin | grep '^\w' | sort -u)
```

On an RPM-based system, with the `dnf-plugins-core` package installed, for `tar` and `iproute`:

```bash
dnf download --resolve --alldeps --arch x86_64 --arch noarch tar iproute
```

Copy the files to a directory of the target system and install them from it:

```bash
sudo dpkg -i ./*.deb                                      # DEB-based systems
sudo dnf install --disablerepo='*' --skip-broken ./*.rpm  # RPM-based systems
```

`--skip-broken` skips the newer versions of packages already installed that conflict with the target system, and installs the rest.

The system with Internet access, where you download the packages and run `--generate-config-files`, needs `curl` and `gawk` (and `openssl` for `--generate-config-files`), besides the base tools `tar`, `grep`, `sed`, `coreutils` and `procps`. If any is missing, the assistant names them and stops. Add `-id|--install-dependencies` to install them automatically; the assistant removes them when it finishes.

---

## Download the packages

### 1. Download the Wazuh Installation Assistant

```bash
curl -fsSO https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-install-5.0.4.sh
chmod 744 wazuh-install-5.0.4.sh
```

To use `pre-release` packages instead, use the following commands:

```bash
curl -fsSO https://packages-staging.xdrsiem.wazuh.info/pre-release/5.x/installation-assistant/wazuh-install-5.0.4-<STAGE>.sh
chmod 744 wazuh-install-5.0.4-<STAGE>.sh
```

### 2. Download packages by architecture using the installation assistant

The download needs root privileges, like every other option of the installation assistant: it writes its log to `/var/log/wazuh-install.log`. The commands below create `wazuh-offline.tar.gz` in the current directory.

#### For RPM

##### x86_64

```bash
sudo bash wazuh-install-5.0.4.sh -dw rpm -da x86_64
```

To install `pre-release` packages instead, use:

```bash
sudo bash wazuh-install-5.0.4-<STAGE>.sh -dw rpm -da x86_64 -d pre-release
```

##### aarch64

```bash
sudo bash wazuh-install-5.0.4.sh -dw rpm -da aarch64
```

To install `pre-release` packages instead, use:

```bash
sudo bash wazuh-install-5.0.4-<STAGE>.sh -dw rpm -da aarch64 -d pre-release
```

#### For DEB

##### amd64

```bash
sudo bash wazuh-install-5.0.4.sh -dw deb -da amd64
```

To install `pre-release` packages instead, use:

```bash
sudo bash wazuh-install-5.0.4-<STAGE>.sh -dw deb -da amd64 -d pre-release
```

##### arm64

```bash
sudo bash wazuh-install-5.0.4.sh -dw deb -da arm64
```

To install `pre-release` packages instead, use:

```bash
sudo bash wazuh-install-5.0.4-<STAGE>.sh -dw deb -da arm64 -d pre-release
```

### 3. Download the certificates configuration file

> **Note:** Steps 3 to 5 are only needed for a distributed deployment. In an all-in-one deployment, the Wazuh packages create the root CA, the certificates and the passwords during the installation, so `config.yml` and `wazuh-install-files.tar` are not used. Go to [step 6](#6-copy-the-necessary-files-to-the-final-host).

```bash
curl -fsS -o config.yml https://packages.wazuh.com/production/5.x/installation-assistant/config-5.0.4.yml
```

To download `pre-release` configuration file instead, use:

```bash
curl -fsS -o config.yml https://packages-staging.xdrsiem.wazuh.info/pre-release/5.x/installation-assistant/config-5.0.4-<STAGE>.yml
```

### 4. Edit `config.yml` to prepare the certificates creation

Replace the node names and IP values with the corresponding names and IP addresses. You need to do this for all the Wazuh server, Wazuh indexer, and Wazuh dashboard nodes. Add as many node fields as needed.

The Wazuh manager nodes need an address that the agents can reach. Do not use `127.0.0.1` for them: the agent listener certificate would only name loopback addresses, no agent could verify it, and the next step fails.

For DNS-based or mixed address configurations, see [Other `config.yml` examples](../../ref/configuration/configuration-files.md#other-configyml-examples).

### 5. Create the certificates

Run the following command in order to create the certificates using the installation assistant script.

```bash
sudo bash wazuh-install-5.0.4.sh -g
```

The root CA, its private key and the passwords stay on this host, in the `wazuh-ca` directory next to the script. Back it up: you need it to add nodes or renew certificates later. Run the command from a directory other users cannot write to, not from `/tmp`: see [Root CA](../../ref/getting-started/usage.md#root-ca).

If agents will connect to a Wazuh manager through a different address, such as a public IP, a NAT address, or a load balancer, add it with `-as|--agent-san <address>`. See [Name the address agents dial](../../ref/getting-started/usage.md#name-the-address-agents-dial).

```bash
sudo bash wazuh-install-5.0.4.sh -g -as <address>
```

### 6. Copy the necessary files to the final host

Copy the packages, the installation assistant and, in a distributed deployment, the certificates to the final host where the offline installation will be carried out.
You can use `scp` to complete this task.

- `wazuh-install-5.0.4.sh`
- `wazuh-offline.tar.gz`
- `wazuh-install-files.tar` (only for a distributed deployment)

`-dw` and `-g` run as root, so `wazuh-offline.tar.gz` and `wazuh-install-files.tar` are owned by `root` with mode `0600`. Copy them with `sudo`, for example `sudo scp`, or make a copy readable by the user that runs `scp`, and remove that copy afterwards. Take special care with `wazuh-install-files.tar`: it holds private keys and passwords.

---

## Next steps

Now, you can continue with the installation of the Wazuh components:

- Installing using the [installation assistant](../offline-installation-assistant-deployments/offline-assisted-install.md).
- Installing [step-by-step](../offline-step-by-step-deployments/offline-step-by-step.md).
