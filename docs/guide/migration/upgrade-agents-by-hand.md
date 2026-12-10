# Upgrading a Wazuh agent manually

You can upgrade an agent yourself, without the migration tool. This worked in a lab for a Linux agent (Red Hat 9,
`.rpm` package), for a Windows agent (Windows Server 2022), in about two minutes each, and for Ubuntu agents (`.deb`
package) from 4.12 and 4.14.

Do the steps in this order. The program of step 5 comes with the Wazuh 5.0.0 package, so a Wazuh 4.x agent does not have
it yet. Run the commands as root on Linux, and in PowerShell as Administrator on Windows.

## Before you start: the agent must run 4.14

The Wazuh 5.0.0 agent package installs only over a Wazuh 4.14.x agent: the `.deb` package refuses a 4.12 agent, for
example. The agent list of the Wazuh dashboard shows each agent's version.

An agent older than 4.14 goes to 4.14 first, with the 4.14 agent package from packages.wazuh.com (the Wazuh 4.x agent
installation guide gives its address). On a `.deb` system, install it without questions, so that the agent keeps its
`ossec.conf` and its key:

```
DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold ./wazuh-agent_4.14.X-1_amd64.deb
```

Use the file name of your package. Without these two settings, `apt-get` stops at a question about `ossec.conf`, and
without a terminal the agent can be left with no key. With them, the step took about a minute in a lab (Ubuntu, from
4.12). Then go on with step 1.

## 1. Get the Wazuh 5.0.0 agent package

Get the package for the agent's system:

- For a published release: packages.wazuh.com. The last lines of the Wazuh 5.0.0 installation point to the agent
  installation guide.
- For a development build: the `artifact_urls.yaml` that Wazuh 5.0.0 was installed from lists it
  (`wazuh_agent_x86_64_rpm`, `wazuh_agent_amd64_deb`, `wazuh_agent_windows`, ...).

Download it on the agent's machine, for example into `/root` or `C:\`, with its address (URL) and file name:

- Linux:

  ```
  cd /root && curl -fsSLO URL
  ```

- Windows:

  ```
  Invoke-WebRequest -Uri URL -OutFile C:\wazuh-agent-5.0.0.msi
  ```

In the commands below, use the file name of your package.

## 2. Install it over the Wazuh 4.x agent

Run this in the folder where the file is. The agent keeps its ID and key, and restarts on Wazuh 5.0.0 by itself, still
on its old manager address. Until step 5 it does not check that it talks to your manager: its log says "TLS
verification is DISABLED".

- Linux, `.rpm` package:

  ```
  dnf install -y ./wazuh-agent-5.0.0.x86_64.rpm
  ```

  `.deb` package:

  ```
  apt-get install -y ./wazuh-agent_5.0.0_amd64.deb
  ```

- Windows:

  ```
  Start-Process msiexec.exe -ArgumentList '/i C:\wazuh-agent-5.0.0.msi /qn' -Wait
  ```

  It prints nothing when it works. Check it with this command; the file names 5.0.0:

  ```
  Get-Content "C:\Program Files (x86)\ossec-agent\VERSION.json"
  ```

## 3. Set its manager address

Set the agent's manager address to an address in the Wazuh 5.0.0 certificate. Most often it is the manager's IP
address, the one the tool's line names. It is the `<address>` inside `<client><server>` in the agent's `ossec.conf`:

- Linux: `/var/ossec/etc/ossec.conf`
- Windows: `C:\Program Files (x86)\ossec-agent\ossec.conf` (the Wazuh 5.0.0 package keeps that folder).

Change it with a text editor, or with these commands. Replace `OLD` with the address it has now and `IP` with the new
one:

- Linux:

  ```
  sed -i 's#<address>OLD</address>#<address>IP</address>#' /var/ossec/etc/ossec.conf
  ```

- Windows:

  ```
  $f = "C:\Program Files (x86)\ossec-agent\ossec.conf"; (Get-Content $f) -replace "<address>OLD</address>", "<address>IP</address>" | Set-Content $f
  ```

  It prints nothing when it works. Check it with this command; it shows the new address:

  ```
  Select-String -Path $f -Pattern "<address>"
  ```

## 4. Make an enrollment token on the Wazuh 5.0.0 manager

On the Wazuh 5.0.0 manager, with `IP` the address of step 3. On a cluster, make it on the master, with `IP` the
master's own address, also for an agent that reports to a worker: the worker's address is not in the master's
certificate, so a token made with it does not work, and every node's certificate comes from the same CA.

```
umask 077
/var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address IP --no-credential > /root/agent.token
```

The token goes into the file, which only root can read (`umask 077`). The screen shows a few lines about it (its id,
the endpoint, when it expires, the pin, "credential: no") and a warning about using an IP address. Both are expected.
This token cannot enroll an agent: it only lets the agent check the manager.

Copy the file to the agent's machine, for example as `/root/agent.token` or `C:\agent.token`.

## 5. Install the manager's CA on the agent

Stop the agent, run `wazuh-agent-auth`, and start the agent:

- Linux:

  ```
  systemctl stop wazuh-agent
  /var/ossec/bin/wazuh-agent-auth --token-file /root/agent.token --certs-only
  systemctl start wazuh-agent
  ```

- Windows:

  ```
  Stop-Service WazuhSvc
  & "C:\Program Files (x86)\ossec-agent\wazuh-agent-auth.exe" --token-file C:\agent.token --certs-only
  Start-Service WazuhSvc
  ```

It says "anchor installed" and writes the CA to `/var/ossec/etc/certs/root-ca.pem` (Windows: `certs\root-ca.pem` in
the agent's folder). Warnings about the "legacy `<client>` block" are expected.

For an agent that reports to a worker, `wazuh-agent-auth --certs-only` then exits with code 6 and asks to point the
agent to the master. This is expected: the CA is the same on every node, so the agent can check its worker. Do not
change its address; start the agent.

Then delete both copies of the token file: the one on the agent (`/root/agent.token` or `C:\agent.token`) and the one
on the manager (`/root/agent.token`).

## After the upgrade

Step 5 is needed: Wazuh 5.0.0 does not send its CA to an agent upgraded by hand.

The agent's settings end as after the tool's upgrade: its `ossec.conf` stays the Wazuh 4.x one, with the new address.
From its `<client>` block, Wazuh 5.0.0 reads only `<server>` and `<enrollment>`. Move `<config-profile>`,
`<notify_time>`, `<auto_restart>` and `<disable-active-response>` from `<client>` into an `<agent>` block, then restart
the agent. Until you move `<config-profile>`, the `<agent_config profile="...">` blocks in its groups' `agent.conf` do
not apply to it. Until you move `<disable-active-response>`, it is ignored, so active response runs again on an agent
where you had turned it off.
`<time-reconnect>` and `<crypto_method>` have no effect on Wazuh 5.0.0. The example, the files on Linux, Windows and
macOS, and how to restart: [After the upgrade](upgrade-agents.md#after-the-upgrade).
A later `--upgrade-agents` shows the agent as "already on Wazuh 5.0.0 and connected securely to your manager" and never
asks it again.

Not tried yet: macOS (its Wazuh 5.0.0 installer stops when the CA is missing, so these steps do not apply as they are),
and the `WAZUH_ENROLLMENT_TOKEN` setting the package mentions while it installs.
