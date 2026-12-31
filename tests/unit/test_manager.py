"""
Unit tests for install_functions/manager.sh

Covers: manager_install, manager_startCluster, manager_isHostAddress, manager_configure,
        manager_setConf, manager_validateConf,
        manager_copyCertificates, manager_setRemotedSans, manager_setApidSans, manager_setApiLoopback
"""

import pytest

from tests.unit.conftest import assert_failure, assert_success, run_bash_function

MANAGER = "install_functions/manager.sh"
COMMON = "common_functions/common.sh"
COMMON_VARS = "common_functions/commonVariables.sh"
BASE_SOURCES = [COMMON_VARS, COMMON, MANAGER]

IGNORE_LOGGER = {"common_logger": "true"}

# The sections of the package file the assistant edits, plus remote.https, which has
# bind_addr and key too.
MANAGER_YML = """# Wazuh - Manager - Default configuration
remote:
  https:
    port: 1517
    bind_addr: "0.0.0.0"
    key: "/etc/wazuh-manager/certs/remoted-key.pem"

indexer:
  hosts:
    - "https://127.0.0.1:9200"
  ssl:
    certificate_authorities:
      - "/etc/wazuh-manager/certs/indexer-ca.pem"

# Cluster
cluster:
  name: "wazuh"
  node_name: "node01"
  node_type: "master"
  key: "a4d7d5519bd7fb8c89f200cfdfd86066"
  port: 1516
  bind_addr: "127.0.0.1"
  nodes:
    - "127.0.0.1"
  hidden: false
"""

# Stands in for wazuh-manager-conf: locate answers like the real one for a
# /section/option pointer, and validate fails when the file has the word INVALID.
MANAGER_CONF_TOOL = r"""#!/usr/bin/env python3
import json, re, sys

args = [a for a in sys.argv[1:] if a != "--skip-file-checks"]
path, command = args[1], args[2]
data = open(path, "rb").read()
if command == "validate":
    if b"INVALID" in data:
        sys.exit("(1244): Invalid configuration at '/cluster/key'")
    print(f"{path}: configuration is valid (referenced files not checked).")
    sys.exit(0)
_, section, option = args[3].encode().split(b"/")
found = []
block = re.search(rb"^" + section + rb":\n((?:[ ].*\n|\n)*)", data, re.M)
if block:
    value = re.search(rb"^  " + option + rb":\s+(\S.*(?:\n    .*)*)", block[1], re.M)
    if value:
        begin, end = (block.start(1) + n for n in value.span(1))
        found.append({"pointer": args[3], "begin": begin, "end": end, "line": 1, "column": 1})
print(json.dumps(found, separators=(",", ":")))
"""


def make_manager_conf(tmp_path, content=MANAGER_YML):
    """Write the configuration file and the fake tool, and return the variables that point to them."""
    conf = tmp_path / "wazuh-manager.yml"
    conf.write_text(content)
    tool = tmp_path / "wazuh-manager-conf"
    tool.write_text(MANAGER_CONF_TOOL)
    tool.chmod(0o755)
    return conf, {"manager_conf_file": str(conf), "manager_conf_tool": str(tool)}


class TestManagerInstall:
    """Tests for manager_install.

    The function:
    1. Finds the pre-downloaded package file in download_dir.
    2. Installs via installCommon_yumInstall or installCommon_aptInstall.
    3. Calls common_checkInstalled and checks install_result / wazuh_installed.
    """

    def _run(self, sys_type, sep, tmp_path, pkg_install_success=True):
        ext = "rpm" if sys_type == "yum" else "deb"
        pkg_dir = tmp_path / "packages"
        pkg_dir.mkdir()
        (pkg_dir / f"wazuh-manager-5.1.0.x86_64.{ext}").touch()

        install_result = "0" if pkg_install_success else "1"
        wazuh_installed = "1" if pkg_install_success else ""

        mocks = {
            **IGNORE_LOGGER,
            "installCommon_aptInstall": f"install_result={install_result}",
            "installCommon_yumInstall": f"install_result={install_result}",
            "common_checkInstalled": f"wazuh_installed={wazuh_installed}; install_result={install_result}",
            "installCommon_rollBack": "true",
        }
        return run_bash_function(
            BASE_SOURCES,
            "manager_install",
            mocks,
            {
                "sys_type": sys_type,
                "sep": sep,
                "wazuh_version": "5.1.0",
                "wazuh_revision": "1",
                "base_path": str(tmp_path),
                "download_packages_directory": "packages",
            },
        )

    def test_fail_package_not_found_yum(self, tmp_path):
        """Exit 1 when no .rpm package file is present in download_dir."""
        result = run_bash_function(
            BASE_SOURCES,
            "manager_install",
            {**IGNORE_LOGGER, "installCommon_rollBack": "true"},
            {
                "sys_type": "yum",
                "sep": "-",
                "wazuh_version": "5.1.0",
                "wazuh_revision": "1",
                "base_path": str(tmp_path),
                "download_packages_directory": "packages",
            },
        )
        assert_failure(result)

    def test_fail_package_not_found_apt(self, tmp_path):
        """Exit 1 when no .deb package file is present in download_dir."""
        result = run_bash_function(
            BASE_SOURCES,
            "manager_install",
            {**IGNORE_LOGGER, "installCommon_rollBack": "true"},
            {
                "sys_type": "apt-get",
                "sep": "=",
                "wazuh_version": "5.1.0",
                "wazuh_revision": "1",
                "base_path": str(tmp_path),
                "download_packages_directory": "packages",
            },
        )
        assert_failure(result)

    def test_fail_yum_install_error(self, tmp_path):
        """Exit 1 when yum package install fails."""
        result = self._run("yum", "-", tmp_path, pkg_install_success=False)
        assert_failure(result)

    def test_fail_apt_install_error(self, tmp_path):
        """Exit 1 when apt package install fails."""
        result = self._run("apt-get", "=", tmp_path, pkg_install_success=False)
        assert_failure(result)

    def test_success_yum_install(self, tmp_path):
        """Exit 0 when yum package install succeeds and component is detected."""
        result = self._run("yum", "-", tmp_path, pkg_install_success=True)
        assert_success(result)

    def test_success_apt_install(self, tmp_path):
        """Exit 0 when apt package install succeeds and component is detected."""
        result = self._run("apt-get", "=", tmp_path, pkg_install_success=True)
        assert_success(result)


class TestManagerStartCluster:
    """Tests for manager_startCluster.

    The function reads the cluster key from the tar file and writes the cluster
    section of the manager config. Only the master listens on the cluster port: it
    binds to its address in config.yml when that address is on the host, and to
    0.0.0.0 with a warning when it is not.
    """

    def _run(self, tmp_path, winame, master_on_host=True):
        conf, conf_vars = make_manager_conf(tmp_path)
        calls = tmp_path / "calls.log"
        is_host = "0" if master_on_host else "1"
        result = run_bash_function(
            BASE_SOURCES,
            "manager_startCluster",
            {
                "common_logger": 'echo "$*"',
                "tar": "echo myclusterkey",
                "manager_isHostAddress": f'echo "$1" >> "{calls}"; return {is_host}',
            },
            {
                "manager_node_names": "(wazuh-master wazuh-worker)",
                "manager_node_ips": "(10.0.0.1 10.0.0.2)",
                "manager_node_types": "(master worker)",
                "winame": winame,
                "tar_file": "/tmp/wazuh-install-files.tar",
                **conf_vars,
                "debug": "",
            },
        )
        checked = calls.read_text().splitlines() if calls.exists() else []
        return result, conf.read_text(), checked

    def test_success_master_binds_to_its_address_on_the_host(self, tmp_path):
        result, conf, checked = self._run(tmp_path, "wazuh-master")
        assert_success(result)
        assert checked == ["10.0.0.1"]
        assert '\n  bind_addr: "10.0.0.1"\n' in conf
        assert '\n  node_type: "master"\n' in conf
        assert '\n  nodes:\n    ["10.0.0.1"]\n' in conf
        assert '\n  key: "myclusterkey"\n' in conf
        assert "-w" not in result.stdout

    def test_success_master_address_not_on_host_keeps_all_interfaces(self, tmp_path):
        result, conf, checked = self._run(tmp_path, "wazuh-master", master_on_host=False)
        assert_success(result)
        assert checked == ["10.0.0.1"]
        assert '\n  bind_addr: "0.0.0.0"\n' in conf
        warning = [line for line in result.stdout.splitlines() if line.startswith("-w ")]
        assert len(warning) == 1
        assert "10.0.0.1" in warning[0]
        assert f"cluster.bind_addr in {tmp_path / 'wazuh-manager.yml'}" in warning[0]

    def test_success_worker_keeps_all_interfaces(self, tmp_path):
        result, conf, checked = self._run(tmp_path, "wazuh-worker")
        assert_success(result)
        assert checked == []
        assert '\n  bind_addr: "0.0.0.0"\n' in conf
        assert '\n  node_type: "worker"\n' in conf
        assert '\n  node_name: "wazuh-worker"\n' in conf
        assert '\n  nodes:\n    ["10.0.0.1"]\n' in conf
        assert "-w" not in result.stdout

    def test_success_only_the_cluster_section_changes(self, tmp_path):
        result, conf, _ = self._run(tmp_path, "wazuh-master")
        assert_success(result)
        before, _ = MANAGER_YML.split("cluster:\n")
        assert conf == before + (
            "cluster:\n"
            '  name: "wazuh_cluster"\n'
            '  node_name: "wazuh-master"\n'
            '  node_type: "master"\n'
            '  key: "myclusterkey"\n'
            "  port: 1516\n"
            '  bind_addr: "10.0.0.1"\n'
            "  nodes:\n"
            '    ["10.0.0.1"]\n'
            "  hidden: false\n"
        )


class TestManagerSetConf:
    """Tests for manager_setConf and manager_validateConf."""

    def _run(self, tmp_path, call, content=MANAGER_YML):
        conf, conf_vars = make_manager_conf(tmp_path, content)
        result = run_bash_function(
            BASE_SOURCES, call, {"common_logger": 'echo "$*"', "installCommon_rollBack": "echo ROLLBACK"}, conf_vars,
        )
        return result, conf

    def test_success_keeps_the_mode_of_the_file(self, tmp_path):
        conf, conf_vars = make_manager_conf(tmp_path)
        conf.chmod(0o660)
        assert_success(run_bash_function(BASE_SOURCES, "manager_setConf /cluster/port 1600", IGNORE_LOGGER, conf_vars))
        assert conf.stat().st_mode & 0o777 == 0o660
        assert conf.read_text() == MANAGER_YML.replace("1516", "1600")

    @pytest.mark.parametrize("pointer", ["/cluster/missing", "/missing/key"])
    def test_fail_when_the_key_is_missing(self, tmp_path, pointer):
        """locate answers [] with exit code 0: the installation must stop and the file stay as it was."""
        result, conf = self._run(tmp_path, f"manager_setConf {pointer} 1; echo CONTINUED")
        assert_failure(result)
        assert f"-e Could not find {pointer} in {conf}" in result.stdout
        assert "ROLLBACK" in result.stdout
        assert "CONTINUED" not in result.stdout
        assert conf.read_text() == MANAGER_YML

    def test_fail_when_the_tool_is_missing(self, tmp_path):
        conf, conf_vars = make_manager_conf(tmp_path)
        conf_vars["manager_conf_tool"] = str(tmp_path / "absent")
        result = run_bash_function(
            BASE_SOURCES, "manager_setConf /cluster/port 1600", {**IGNORE_LOGGER, "installCommon_rollBack": "true"}, conf_vars,
        )
        assert_failure(result)
        assert conf.read_text() == MANAGER_YML

    def test_success_valid_file(self, tmp_path):
        result, _ = self._run(tmp_path, "manager_validateConf")
        assert_success(result)
        assert "ROLLBACK" not in result.stdout

    def test_fail_invalid_file_shows_the_message(self, tmp_path):
        result, _ = self._run(tmp_path, "manager_validateConf; echo CONTINUED", MANAGER_YML + "INVALID")
        assert_failure(result)
        assert "(1244): Invalid configuration at '/cluster/key'" in result.stdout
        assert "ROLLBACK" in result.stdout
        assert "CONTINUED" not in result.stdout


class TestManagerIsHostAddress:
    """Tests for manager_isHostAddress.

    An IP must be an address of the host. A name must resolve to at least one
    address of the host and to no address outside it (loopback aside), because
    the master binds every address the name resolves to.
    """

    def _run(self, address, resolved=()):
        lines = "".join(f"{ip}      STREAM {address}\\n" for ip in resolved)
        return run_bash_function(
            [*BASE_SOURCES, "cert_tool/certFunctions.sh"],
            f"manager_isHostAddress '{address}'",
            {
                **IGNORE_LOGGER,
                "cert_hostAddresses": "printf '%s\\n' 10.0.0.5 2001:db8::5 master.example.com",
                "getent": f"printf '{lines}'",
            },
        )

    def test_success_ip_on_host(self):
        assert_success(self._run("10.0.0.5"))

    def test_success_ipv6_on_host_any_case(self):
        assert_success(self._run("2001:DB8::5"))

    def test_fail_ip_not_on_host(self):
        assert_failure(self._run("203.0.113.7"))

    def test_fail_host_name_is_not_compared_as_text(self):
        assert_failure(self._run("master.example.com"))

    def test_success_name_resolves_to_host(self):
        assert_success(self._run("master.example.com", ["10.0.0.5", "127.0.1.1"]))

    def test_fail_name_resolves_only_to_loopback(self):
        assert_failure(self._run("master.example.com", ["127.0.1.1"]))

    def test_fail_name_resolves_also_outside_host(self):
        assert_failure(self._run("master.example.com", ["10.0.0.5", "203.0.113.7"]))

    def test_fail_name_does_not_resolve(self):
        assert_failure(self._run("master.example.com"))


class TestManagerConfigure:
    """Tests for manager_configure.

    The pairs are placed before the package creates the wazuh-manager group, so
    manager_configure gives them to the group and runs the package resolver again.
    It also writes every Wazuh indexer in indexer.hosts.
    """

    def _run(self, tmp_path, extra_mocks=None, extra_vars=None, indexers=("1.1.1.1",)):
        _, conf_vars = make_manager_conf(tmp_path)
        return run_bash_function(
            BASE_SOURCES,
            "manager_configure",
            {**IGNORE_LOGGER, "chown": "true", "chmod": "true", **(extra_mocks or {})},
            {
                "manager_cert_path": "/certs", "indexer_node_ips": f"({' '.join(indexers)})", "debug": "",
                "manager_resolver": "true", **conf_vars, **(extra_vars or {}),
            },
        )

    @pytest.mark.parametrize("indexers", [["10.0.0.11"], ["10.0.0.11", "10.0.0.12", "10.0.0.13"]])
    def test_success_writes_every_indexer(self, tmp_path, indexers):
        result = self._run(tmp_path, indexers=indexers)
        assert_success(result)
        hosts = ", ".join(f'"https://{ip}:9200"' for ip in indexers)
        assert (tmp_path / "wazuh-manager.yml").read_text() == MANAGER_YML.replace(
            '- "https://127.0.0.1:9200"', f"[{hosts}]"
        )

    def test_success_gives_every_pair_to_the_service_group(self, tmp_path):
        log = tmp_path / "perm.log"
        result = self._run(
            tmp_path,
            {"chown": f'echo "chown $*" >> "{log}"', "chmod": f'echo "chmod $*" >> "{log}"'},
        )
        assert_success(result)
        calls = log.read_text().splitlines()
        assert "chown root:wazuh-manager /certs /certs/*.pem" in calls
        assert "chmod 750 /certs" in calls
        assert "chmod 640 /certs/*.pem" in calls

    def test_success_runs_the_resolver_without_issuing(self, tmp_path):
        log = tmp_path / "resolver.log"
        result = self._run(tmp_path, extra_vars={"manager_resolver": f'echo "resolver" >> "{log}"; echo'})
        assert_success(result)
        assert log.read_text().splitlines() == ["resolver"]
        assert "--upgrade -H /var/wazuh-manager" in result.stdout


class TestManagerCopyCertificates:
    """Tests for manager_copyCertificates.

    Before the package is installed, the CA certificate (as the manager CA, the agents
    bundle and the indexer CA) and the pairs of the node are placed from the tar file
    with the names the package expects. The CA key is never placed.
    """

    MEMBERS = [
        "root-ca.pem", "wazuh-master-remoted.pem", "wazuh-master-remoted-key.pem",
        "wazuh-master-apid.pem", "wazuh-master-apid-key.pem",
    ]

    def _run(self, tmp_path, members):
        import subprocess

        staging = tmp_path / "wazuh-install-files"
        staging.mkdir()
        for name in members:
            (staging / name).write_text(name)
        tar_file = tmp_path / "wazuh-install-files.tar"
        subprocess.run(["tar", "-cf", str(tar_file), "-C", str(tmp_path), "wazuh-install-files/"], check=True)
        config = tmp_path / "etc-wazuh-manager"

        result = run_bash_function(
            [*BASE_SOURCES, "install_functions/installCommon.sh"],
            "manager_copyCertificates",
            # install -o root needs root; the owner is set after the package is installed.
            {**IGNORE_LOGGER, "install": 'if [ "$1" = -d ]; then shift 7; mkdir -p "$@"; else cp "${@: -2:1}" "${@: -1}"; fi'},
            {
                "winame": "wazuh-master", "manager_config_path": str(config),
                "manager_cert_path": str(config / "certs"), "tar_file": str(tar_file), "debug": "",
            },
        )
        return result, config

    def test_success_places_pairs_with_package_names(self, tmp_path):
        result, config = self._run(tmp_path, self.MEMBERS)
        assert_success(result)
        certs = config / "certs"
        assert (config / "ca" / "root-ca.pem").read_text() == "root-ca.pem"
        assert not (config / "ca" / "root-ca.key").exists()
        assert (certs / "root-ca.pem").read_text() == "root-ca.pem"
        assert (certs / "indexer-ca.pem").read_text() == "root-ca.pem"
        assert not (certs / "indexer-connector.pem").exists()
        assert not (certs / "indexer-connector-key.pem").exists()
        assert (certs / "remoted.pem").read_text() == "wazuh-master-remoted.pem"
        assert (certs / "remoted-key.pem").read_text() == "wazuh-master-remoted-key.pem"
        assert (certs / "apid.pem").read_text() == "wazuh-master-apid.pem"
        assert (certs / "apid-key.pem").read_text() == "wazuh-master-apid-key.pem"

    def test_success_old_tar_client_pair_not_placed(self, tmp_path):
        """A tar from an older certs tool still has <node>.pem: it is not placed."""
        result, config = self._run(tmp_path, [*self.MEMBERS, "wazuh-master.pem", "wazuh-master-key.pem"])
        assert_success(result)
        assert sorted(p.name for p in (config / "certs").iterdir()) == [
            "apid-key.pem", "apid.pem", "indexer-ca.pem", "remoted-key.pem", "remoted.pem", "root-ca.pem",
        ]

    def test_fail_when_remoted_pair_missing(self, tmp_path):
        result, _ = self._run(tmp_path, ["root-ca.pem"])
        assert_failure(result)

    def test_fail_when_apid_pair_missing(self, tmp_path):
        """A tar from a certs tool that predates the Server API pair."""
        result, _ = self._run(tmp_path, ["root-ca.pem", "wazuh-master-remoted.pem", "wazuh-master-remoted-key.pem"])
        assert_failure(result)


class TestManagerSetRemotedSans:
    """Tests for manager_setRemotedSans.

    On an all-in-one install the manager package issues remoted.pem. Addresses given
    with -as|--agent-san reach it through WAZUH_MANAGER_REMOTED_CERT_SANS in the manager
    local.env, together with the host addresses, because the variable replaces the
    discovered list.
    """

    def _run(self, tmp_path, agent_san, function="manager_setRemotedSans", san_var="agent_san"):
        config = tmp_path / "etc-wazuh-manager"
        result = run_bash_function(
            [*BASE_SOURCES, "cert_tool/certFunctions.sh", "common_functions/credentials.sh"],
            function,
            {
                **IGNORE_LOGGER, "chown": "true",
                "install": 'mkdir -p "${@: -1}"',
                "cert_hostAddresses": "printf '%s\\n' 10.0.0.5 host.example.com",
            },
            {san_var: f"({' '.join(agent_san)})", "manager_config_path": str(config), "debug": ""},
        )
        env = config / "local.env"
        return result, env.read_text() if env.exists() else ""

    def test_success_nothing_written_without_agent_san(self, tmp_path):
        result, env = self._run(tmp_path, [])
        assert_success(result)
        assert env == ""

    def test_success_types_and_dedups_addresses(self, tmp_path):
        result, env = self._run(tmp_path, ["203.0.113.7", "wazuh.example.com", "10.0.0.5"])
        assert_success(result)
        assert env == "WAZUH_MANAGER_REMOTED_CERT_SANS=IP:203.0.113.7,DNS:wazuh.example.com,IP:10.0.0.5,DNS:host.example.com\n"


class TestManagerSetApidSans:
    """Tests for manager_setApidSans: same as the agent listener, for apid.pem."""

    def _run(self, tmp_path, api_san):
        return TestManagerSetRemotedSans()._run(tmp_path, api_san, "manager_setApidSans", "api_san")

    def test_success_nothing_written_without_api_san(self, tmp_path):
        result, env = self._run(tmp_path, [])
        assert_success(result)
        assert env == ""

    def test_success_types_and_dedups_addresses(self, tmp_path):
        result, env = self._run(tmp_path, ["203.0.113.7", "api.example.com", "10.0.0.5"])
        assert_success(result)
        assert env == "WAZUH_MANAGER_APID_CERT_SANS=IP:203.0.113.7,DNS:api.example.com,IP:10.0.0.5,DNS:host.example.com\n"
        assert "REMOTED" not in env


class TestManagerSetApiLoopback:
    """Tests for manager_setApiLoopback: on an all-in-one the Server API listens on loopback only, unless -ap|--api-san is given."""

    PACKAGE_API_YAML = (
        "# USE THIS FILE AS A TEMPLATE. UNCOMMENT LINES TO APPLY CUSTOM CONFIGURATION\n"
        "\n"
        "# host: ['0.0.0.0', '::']\n"
        "# port: 55000\n"
        "\n"
        "# https:\n"
        "#  enabled: yes\n"
    )

    def _run(self, api_conf, api_san=()):
        return run_bash_function(
            BASE_SOURCES,
            "manager_setApiLoopback",
            {"common_logger": 'echo "LOG $*"'},
            {"api_san": f"({' '.join(api_san)})", "manager_api_conf_file": str(api_conf), "debug": ""},
        )

    def test_success_sets_loopback_in_package_template(self, tmp_path):
        api_conf = tmp_path / "api.yaml"
        api_conf.write_text(self.PACKAGE_API_YAML)
        result = self._run(api_conf)
        assert_success(result)
        assert api_conf.read_text() == self.PACKAGE_API_YAML.replace(
            "# host: ['0.0.0.0', '::']", "host: ['127.0.0.1', '::1']"
        )
        assert "LOG -w" not in result.stdout

    def test_success_replaces_an_uncommented_host(self, tmp_path):
        api_conf = tmp_path / "api.yaml"
        api_conf.write_text("host: ['0.0.0.0', '::']\nport: 55000\n")
        result = self._run(api_conf)
        assert_success(result)
        assert api_conf.read_text() == "host: ['127.0.0.1', '::1']\nport: 55000\n"

    def test_success_warns_when_host_option_is_missing(self, tmp_path):
        api_conf = tmp_path / "api.yaml"
        api_conf.write_text("# port: 55000\n")
        result = self._run(api_conf)
        assert_success(result)
        assert api_conf.read_text() == "# port: 55000\n"
        assert "LOG -w Could not set the host option" in result.stdout

    def test_success_warns_when_file_is_missing(self, tmp_path):
        result = self._run(tmp_path / "missing.yaml")
        assert_success(result)
        assert "LOG -w Could not set the host option" in result.stdout

    def test_success_keeps_package_default_with_api_san(self, tmp_path):
        api_conf = tmp_path / "api.yaml"
        api_conf.write_text(self.PACKAGE_API_YAML)
        result = self._run(api_conf, ["api.example.com"])
        assert_success(result)
        assert api_conf.read_text() == self.PACKAGE_API_YAML
        assert "LOG -d Server API addresses given with -ap|--api-san" in result.stdout
        assert "LOG -w" not in result.stdout
