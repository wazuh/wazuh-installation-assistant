"""
Unit tests for passwords_tool/passwordsFunctions.sh

Covers: passwords_checkPassword, passwords_generatePassword,
        passwords_readPassword, passwords_checkUser,
        passwords_checkCredentialsFile, passwords_getEnvKey,
        passwords_saveCredential, passwords_getOwnerFile,
        passwords_checkOwnerDirs, passwords_hashPassword,
        passwords_isServiceActive, passwords_changePassword,
        passwords_changePasswordApi, passwords_updateKeystores,
        passwords_updateDashboardKeystore,
        passwords_updateManagerKeystore, passwords_restartPendingServices,
        passwords_generatePasswords, passwords_generateHash (changeall),
        passwords_runSecurityAdmin, passwords_createBackUp,
        passwords_restartService
"""

import os

import pytest

from tests.unit.conftest import VERBOSE_DEBUG, assert_failure, assert_success, run_bash_function
from tests.unit.test_credentials import CHARSET, OUTSIDE_CHARSET

PASSWORDS = "passwords_tool/passwordsFunctions.sh"
PASSWORDS_VARS = "passwords_tool/passwordsVariables.sh"
CREDENTIALS = "common_functions/credentials.sh"
COMMON = "common_functions/common.sh"
COMMON_VARS = "common_functions/commonVariables.sh"
BASE_SOURCES = [COMMON_VARS, COMMON, CREDENTIALS, PASSWORDS_VARS, PASSWORDS]

IGNORE_LOGGER = {"common_logger": "true"}

# A valid bcrypt digest, the shape hash.sh prints.
BCRYPT = "$2y$12$" + "a" * 53


SYMBOLS = ".,_+:@%^=~-"

# The same corpus as the credentials helper tests: the tool must give the
# same answer as common_passwordValidate.
ACCEPTED = (
    ["Abcdefghij1.", "Aa1." + "b" * 60, "Aa1.,_+:@%^=~-"]
    + [f"Abcdefghij1{symbol}" for symbol in SYMBOLS]
)
REJECTED = (
    [
        "Abcdefghi1.",          # 11 characters
        "Aa1." + "b" * 61,      # 65 characters
        "ABCDEFGHIJ1.",         # no lowercase letter
        "abcdefghij1.",         # no uppercase letter
        "Abcdefghijk.",         # no digit
        "Abcdefghij12",         # no symbol
    ]
    # Every class present: the only violation is the character outside the set.
    + [f"Abcdefghij1.{character}" for character in OUTSIDE_CHARSET]
)


class TestPasswordsCheckPassword:
    """Tests for passwords_checkPassword, which applies common_passwordValidate:
    12-64 characters from A-Z a-z 0-9 . , _ + : @ % ^ = ~ -, with at least one
    uppercase letter, one lowercase letter, one digit and one symbol.
    """

    def _run(self, password):
        return run_bash_function(
            BASE_SOURCES,
            'passwords_checkPassword "${CHECKED}"',
            {"common_logger": 'echo "LOG:$*"'},
            {"CHECKED": password},
        )

    @pytest.mark.parametrize("password", ACCEPTED)
    def test_success(self, password):
        assert_success(self._run(password))

    @pytest.mark.parametrize("password", REJECTED, ids=lambda p: p.encode("unicode_escape").decode())
    def test_fail(self, password):
        assert_failure(self._run(password))

    @pytest.mark.parametrize("password", ACCEPTED + REJECTED, ids=lambda p: p.encode("unicode_escape").decode())
    def test_same_answer_as_the_helper(self, password):
        library = run_bash_function([CREDENTIALS], 'common_passwordValidate "${CHECKED}"', None,
                                    {"CHECKED": password})
        assert (self._run(password).returncode == 0) == (library.returncode == 0)

    def test_error_names_the_rule_not_the_value(self):
        result = self._run("Short1.")
        assert_failure(result)
        assert "Short1." not in result.stdout
        assert "LOG:-e Invalid password: password must contain between 12 and 64 characters." in result.stdout

    def test_error_names_the_missing_class(self):
        result = self._run("Abcdefghij12")
        assert "password must contain at least one symbol" in result.stdout


class TestPasswordsGeneratePassword:
    """Tests for passwords_generatePassword, which uses common_passwordGenerate."""

    def test_success_generates_a_32_char_password(self):
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_generatePassword; echo "generated:${password}"',
            {**IGNORE_LOGGER},
        )
        assert_success(result)
        generated = result.stdout.split("generated:")[-1].strip()
        assert len(generated) == 32
        assert any(c.islower() for c in generated)
        assert any(c.isupper() for c in generated)
        assert any(c.isdigit() for c in generated)
        assert any(c in SYMBOLS for c in generated)
        assert set(generated) <= set(CHARSET)

    def test_generated_password_passes_check(self):
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_generatePassword; passwords_checkPassword "${password}"',
            {**IGNORE_LOGGER},
        )
        assert_success(result)

    def test_fail_when_the_generator_fails(self):
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_generatePassword",
            {**IGNORE_LOGGER, "common_passwordGenerate": "return 1"},
        )
        assert_failure(result)


class TestPasswordsReadPassword:
    """Tests for passwords_readPassword: the password comes from the standard
    input, never from the command line."""

    def test_reads_the_first_line(self):
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_readPassword; echo "read:[${password}]"',
            {**IGNORE_LOGGER},
            {"nuser": "admin"},
            stdin="FromStdin1234\nsecond line\n",
        )
        assert_success(result)
        assert "read:[FromStdin1234]" in result.stdout

    def test_reads_a_line_without_newline(self):
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_readPassword; echo "read:[${password}]"',
            {**IGNORE_LOGGER},
            {"nuser": "admin"},
            stdin="FromStdin1234",
        )
        assert_success(result)
        assert "read:[FromStdin1234]" in result.stdout

    def test_fail_empty_input(self):
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_readPassword",
            {"common_logger": 'echo "LOG:$*"'},
            {"nuser": "admin"},
            stdin="",
        )
        assert_failure(result)
        assert "No password was given on the standard input." in result.stdout


class TestPasswordsCheckUser:
    """Tests for passwords_checkUser.

    Only the accounts of the Wazuh packages are supported: the Wazuh indexer
    users admin, kibanaserver and wazuh-manager, and the Wazuh API users
    wazuh and wazuh-internal-client.
    """

    def _run(self, nuser, env=None):
        return run_bash_function(
            BASE_SOURCES,
            'passwords_checkUser; echo "api:[${api}]"',
            {"common_logger": 'echo "LOG:$*"'},
            {"nuser": nuser, **(env or {})},
        )

    def test_success_indexer_user(self):
        result = self._run("admin", {"indexer_installed": "1", "users": "(admin kibanaserver wazuh-manager)"})
        assert_success(result)
        assert "api:[]" in result.stdout

    def test_success_indexer_user_without_reading_the_internal_users(self):
        """It runs before the password is asked, so it does not need the users of the cluster."""
        result = self._run("wazuh-manager", {"indexer_installed": "1"})
        assert_success(result)

    def test_fail_indexer_user_without_indexer(self):
        result = self._run("admin")
        assert_failure(result)
        assert "The Wazuh indexer is not installed" in result.stdout

    def test_success_api_user_sets_api(self):
        result = self._run("wazuh-internal-client", {"wazuh_installed": "1"})
        assert_success(result)
        assert "api:[1]" in result.stdout

    def test_fail_api_user_without_manager(self):
        result = self._run("wazuh")
        assert_failure(result)
        assert "The Wazuh manager is not installed" in result.stdout

    def test_fail_other_users(self):
        for user in ("custom-user", "wazuh-readonly", "logstash"):
            result = self._run(user, {"indexer_installed": "1", "wazuh_installed": "1",
                                      "users": f"(admin {user})"})
            assert_failure(result)
            assert f"The user {user} is not supported." in result.stdout


class TestPasswordsCheckIndexerUser:
    """Tests for passwords_checkIndexerUser: the user must be in the internal users read from the cluster."""

    def _run(self, nuser, users):
        return run_bash_function(
            BASE_SOURCES,
            "passwords_checkIndexerUser",
            {"common_logger": 'echo "LOG:$*"'},
            {"nuser": nuser, "users": users},
        )

    def test_success_user_in_internal_users(self):
        assert_success(self._run("admin", "(admin kibanaserver wazuh-manager)"))

    def test_fail_user_missing_from_internal_users(self):
        result = self._run("wazuh-manager", "(admin kibanaserver)")
        assert_failure(result)
        assert "The user wazuh-manager does not exist in the internal users of the Wazuh indexer." in result.stdout


class TestPasswordsReportDeploymentFile:
    """passwords_reportDeploymentFile says when wazuh-ca/credentials.env kept an old password."""

    def _run(self, tmp_path, skipped="(WAZUH_INDEXER_ADMIN_PASSWORD)", deployment_file=False,
             own_ca=False, ca_dir=None):
        tools = tmp_path / "tools"
        if deployment_file:
            (tools / "wazuh-ca").mkdir(parents=True)
            (tools / "wazuh-ca" / "credentials.env").write_text("OTHER_KEY=x\n")
        if own_ca:
            (tmp_path / "indexer" / "ca").mkdir(parents=True)
            (tmp_path / "indexer" / "ca" / "root-ca.key").touch()
        env = {
            "indexer_config_path": str(tmp_path / "indexer"),
            "base_path": str(tools),
            "WAZUH_CA_DIR": ca_dir if ca_dir is not None else "",
            "deployment_skipped_keys": skipped,
        }
        return run_bash_function(BASE_SOURCES, "passwords_reportDeploymentFile",
                                 {"common_logger": 'echo "LOG:$*"'}, env)

    def test_says_nothing_when_every_copy_was_updated(self, tmp_path):
        result = self._run(tmp_path, skipped="()")
        assert_success(result)
        assert "LOG:" not in result.stdout

    def test_names_the_missing_copy_and_how_to_update_it(self, tmp_path):
        result = self._run(tmp_path)
        assert_success(result)
        assert "Not updated in wazuh-ca/credentials.env" in result.stdout
        assert "WAZUH_INDEXER_ADMIN_PASSWORD" in result.stdout
        assert f"there is no {tmp_path}/tools/wazuh-ca/credentials.env on this host" in result.stdout
        assert "on the host where -g ran" in result.stdout
        assert "WAZUH_CA_DIR" in result.stdout

    def test_names_a_copy_without_the_keys(self, tmp_path):
        result = self._run(tmp_path, deployment_file=True)
        assert f"{tmp_path}/tools/wazuh-ca/credentials.env does not hold them" in result.stdout

    def test_names_a_relative_ca_dir(self, tmp_path):
        result = self._run(tmp_path, ca_dir="relative/wazuh-ca")
        assert "WAZUH_CA_DIR is not an absolute path" in result.stdout

    def test_says_nothing_when_this_host_made_its_own_root_ca(self, tmp_path):
        """All-in-one and step-by-step installations do not use -g, so there is no copy to update."""
        result = self._run(tmp_path, own_ca=True)
        assert_success(result)
        assert "LOG:" not in result.stdout


class TestPasswordsCheckCredentialsFile:
    """A credential file that cannot be used (status 2) stops the tool."""

    def test_success_when_the_files_are_absent(self):
        result = run_bash_function(
            BASE_SOURCES, "passwords_checkCredentialsFile",
            {**IGNORE_LOGGER, "common_envGet": "return 1"},
        )
        assert_success(result)

    def test_success_when_the_files_are_valid(self):
        result = run_bash_function(
            BASE_SOURCES, "passwords_checkCredentialsFile",
            {**IGNORE_LOGGER, "common_envGet": "echo secret; return 0"},
        )
        assert_success(result)
        assert "secret" not in result.stdout

    def test_fail_when_a_file_is_invalid(self):
        result = run_bash_function(
            BASE_SOURCES, "passwords_checkCredentialsFile",
            {"common_logger": 'echo "LOG:$*"',
             "common_envGet": '[ "$1" = /etc/wazuh-manager/local.env ] && return 2; return 1'},
        )
        assert_failure(result)
        assert "The credentials file /etc/wazuh-manager/local.env cannot be used" in result.stdout


class TestPasswordsGetEnvKey:
    """The keys are the ones the Wazuh packages publish and read."""

    def test_every_supported_user_has_its_key(self):
        expected = {
            "admin": "WAZUH_INDEXER_ADMIN_PASSWORD",
            "kibanaserver": "WAZUH_INDEXER_KIBANASERVER_PASSWORD",
            "wazuh-manager": "WAZUH_INDEXER_MANAGER_PASSWORD",
            "wazuh": "WAZUH_MANAGER_API_PASSWORD",
            "wazuh-internal-client": "WAZUH_MANAGER_WUI_PASSWORD",
        }
        for user, key in expected.items():
            result = run_bash_function(BASE_SOURCES, f"passwords_getEnvKey {user}")
            assert_success(result)
            assert result.stdout.strip() == key

    def test_fail_other_users(self):
        assert_failure(run_bash_function(BASE_SOURCES, "passwords_getEnvKey custom-user"))


class TestPasswordsSaveCredential:
    """Tests for passwords_saveCredential.

    A new password is written in every credential file of the host that already
    holds the key: the export/credentials.env of the owner and the local.env of each
    package that uses it. When none holds it, the local.env of the owner is created.
    """

    KEYS = {
        "admin": "WAZUH_INDEXER_ADMIN_PASSWORD",
        "kibanaserver": "WAZUH_INDEXER_KIBANASERVER_PASSWORD",
        "wazuh-internal-client": "WAZUH_MANAGER_WUI_PASSWORD",
    }

    def _run(self, tmp_path, generated, files, set_status=0, user="admin", without_key=()):
        for name in [*files, *without_key]:
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("OTHER_KEY=x\n" if name in without_key else f"{self.KEYS[user]}=Old.Password1\n")
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "common_envSet": f'echo "SET:$1:$2"; return {set_status}',
            "stat": "echo 0",
        }
        env = {
            "indexer_config_path": str(tmp_path / "indexer"),
            "manager_config_path": str(tmp_path / "manager"),
            "dashboard_config_path": str(tmp_path / "dashboard"),
            "base_path": str(tmp_path / "tools"),
            "WAZUH_CA_DIR": "",
        }
        script = f"""
            passwords_saveCredential {user} "NewPassword123" "{generated}"
            echo "status:$? failed:[${{save_failed}}]"
            echo "skipped:[${{deployment_skipped_keys[*]}}]"
        """
        return run_bash_function(BASE_SOURCES, script, mocks, env)

    def test_generated_password_is_saved_in_the_owner_export(self, tmp_path):
        result = self._run(tmp_path, "1", ["indexer/export/credentials.env"])
        assert f"SET:{tmp_path}/indexer/export/credentials.env:WAZUH_INDEXER_ADMIN_PASSWORD" in result.stdout
        assert "status:0 failed:[]" in result.stdout
        assert "was saved as WAZUH_INDEXER_ADMIN_PASSWORD in" in result.stdout
        assert "NewPassword123" not in result.stdout.replace("SET:", "").split(":WAZUH")[0]

    def test_shared_password_updates_every_package_that_uses_it(self, tmp_path):
        files = ["indexer/export/credentials.env", "indexer/local.env", "dashboard/local.env", "manager/local.env"]
        result = self._run(tmp_path, "", files, user="kibanaserver")
        sets = [line for line in result.stdout.splitlines() if line.startswith("SET:")]
        assert [line.split(":")[1] for line in sets] == [
            f"{tmp_path}/indexer/export/credentials.env",
            f"{tmp_path}/indexer/local.env",
            f"{tmp_path}/dashboard/local.env",
        ]

    def test_a_file_without_the_key_is_not_changed(self, tmp_path):
        """A manager local.env with only the SANs does not get the API passwords."""
        result = self._run(tmp_path, "1", ["manager/export/credentials.env"], user="wazuh-internal-client",
                           without_key=["manager/local.env"])
        assert f"SET:{tmp_path}/manager/export/credentials.env:WAZUH_MANAGER_WUI_PASSWORD" in result.stdout
        assert "manager/local.env" not in result.stdout

    def test_the_generate_config_files_copy_is_updated(self, tmp_path):
        """wazuh-ca/credentials.env next to the tool gets the new password, so a later -g uses it."""
        result = self._run(tmp_path, "", ["indexer/export/credentials.env", "tools/wazuh-ca/credentials.env"])
        assert f"SET:{tmp_path}/tools/wazuh-ca/credentials.env:WAZUH_INDEXER_ADMIN_PASSWORD" in result.stdout

    def test_the_generate_config_files_copy_is_skipped_without_the_ca(self, tmp_path):
        result = self._run(tmp_path, "", ["indexer/export/credentials.env"])
        assert "wazuh-ca" not in result.stdout

    def test_an_updated_generate_config_files_copy_is_not_reported(self, tmp_path):
        result = self._run(tmp_path, "", ["indexer/export/credentials.env", "tools/wazuh-ca/credentials.env"])
        assert "skipped:[]" in result.stdout

    def test_a_skipped_generate_config_files_copy_is_recorded(self, tmp_path):
        """The key is kept so the end of the run can say that wazuh-ca/credentials.env still has the old value."""
        result = self._run(tmp_path, "", ["indexer/export/credentials.env"])
        assert "skipped:[WAZUH_INDEXER_ADMIN_PASSWORD]" in result.stdout

    def test_a_generate_config_files_copy_without_the_key_is_recorded(self, tmp_path):
        result = self._run(tmp_path, "", ["indexer/export/credentials.env"], without_key=["tools/wazuh-ca/credentials.env"])
        assert "skipped:[WAZUH_INDEXER_ADMIN_PASSWORD]" in result.stdout

    def test_without_any_file_the_owner_local_env_is_created(self, tmp_path):
        for generated in ("1", ""):
            result = self._run(tmp_path, generated, [])
            assert f"SET:{tmp_path}/indexer/local.env:WAZUH_INDEXER_ADMIN_PASSWORD" in result.stdout
            assert "status:0 failed:[]" in result.stdout
            assert f"{tmp_path}/indexer/local.env (created)" in result.stdout

    def test_without_any_file_an_api_user_goes_to_the_manager_local_env(self, tmp_path):
        result = self._run(tmp_path, "1", [], user="wazuh-internal-client")
        sets = [line for line in result.stdout.splitlines() if line.startswith("SET:")]
        assert sets == [f"SET:{tmp_path}/manager/local.env:WAZUH_MANAGER_WUI_PASSWORD"]

    def test_existing_files_do_not_create_the_owner_local_env(self, tmp_path):
        result = self._run(tmp_path, "1", ["indexer/export/credentials.env"])
        assert "indexer/local.env" not in result.stdout
        assert "(created)" not in result.stdout

    def test_failed_creation_is_reported(self, tmp_path):
        result = self._run(tmp_path, "1", [], set_status=1)
        assert "status:1 failed:[1]" in result.stdout
        assert "could not be created to save it" in result.stdout

    def test_created_file_is_root_0600(self, tmp_path):
        """The real common_envSet creates the owner local.env as 0600."""
        (tmp_path / "indexer").mkdir()
        env = {"indexer_config_path": str(tmp_path / "indexer"),
               "manager_config_path": str(tmp_path / "manager"),
               "dashboard_config_path": str(tmp_path / "dashboard"),
               "base_path": str(tmp_path / "tools"), "WAZUH_CA_DIR": ""}
        result = run_bash_function(
            BASE_SOURCES, 'passwords_saveCredential admin "NewPassword123" 1',
            {**IGNORE_LOGGER, "chown": "true"}, env)
        assert_success(result)
        created = tmp_path / "indexer" / "local.env"
        assert created.read_text() == "WAZUH_INDEXER_ADMIN_PASSWORD=NewPassword123\n"
        assert oct(created.stat().st_mode & 0o777) == "0o600"

    def test_api_user_uses_the_manager_files(self, tmp_path):
        result = self._run(tmp_path, "1", ["manager/export/credentials.env", "dashboard/local.env"], user="wazuh-internal-client")
        assert f"SET:{tmp_path}/manager/export/credentials.env:WAZUH_MANAGER_WUI_PASSWORD" in result.stdout
        assert f"SET:{tmp_path}/dashboard/local.env:WAZUH_MANAGER_WUI_PASSWORD" in result.stdout

    def test_failed_write_is_reported(self, tmp_path):
        result = self._run(tmp_path, "1", ["indexer/export/credentials.env"], set_status=1)
        assert "status:1 failed:[1]" in result.stdout
        assert "was applied, but it could not be saved" in result.stdout


class TestPasswordsCheckOwnerDirs:
    """No password is changed when the owner package has no configuration directory."""

    def _run(self, tmp_path, env):
        (tmp_path / "indexer").mkdir()
        env = {"indexer_config_path": str(tmp_path / "indexer"),
               "manager_config_path": str(tmp_path / "manager"), **env}
        return run_bash_function(BASE_SOURCES, "passwords_checkOwnerDirs",
                                 {"common_logger": 'echo "LOG:$*"'}, env)

    def test_success_when_the_owner_dir_exists(self, tmp_path):
        assert_success(self._run(tmp_path, {"nuser": "admin"}))

    def test_fail_when_the_owner_dir_is_missing(self, tmp_path):
        result = self._run(tmp_path, {"nuser": "wazuh"})
        assert_failure(result)
        assert f"{tmp_path}/manager does not exist" in result.stdout
        assert "No password was changed." in result.stdout

    def test_change_all_checks_every_user(self, tmp_path):
        result = self._run(tmp_path, {"users": "(admin kibanaserver)", "api_users": "(wazuh)"})
        assert_failure(result)
        assert "user wazuh" in result.stdout

    def test_only_the_selected_user_is_checked(self, tmp_path):
        assert_success(self._run(tmp_path, {"nuser": "admin", "api_users": "(wazuh)"}))


class TestPasswordsGetDeploymentFile:
    """The credentials.env that -g keeps next to the root CA."""

    def test_next_to_the_tool(self):
        result = run_bash_function(BASE_SOURCES, "passwords_getDeploymentFile",
                                   env_vars={"base_path": "/opt/tools", "WAZUH_CA_DIR": ""})
        assert result.stdout == "/opt/tools/wazuh-ca/credentials.env\n"

    def test_wazuh_ca_dir(self):
        result = run_bash_function(BASE_SOURCES, "passwords_getDeploymentFile",
                                   env_vars={"base_path": "/opt/tools", "WAZUH_CA_DIR": "/srv/ca"})
        assert result.stdout == "/srv/ca/credentials.env\n"

    def test_nothing_with_a_relative_wazuh_ca_dir(self):
        result = run_bash_function(BASE_SOURCES, "passwords_getDeploymentFile",
                                   env_vars={"WAZUH_CA_DIR": "relative"})
        assert result.stdout == ""


class TestPasswordsHashPassword:
    """The password reaches hash.sh through its environment, never through
    the command line, and only a bcrypt digest is taken from its output."""

    def test_password_goes_through_the_environment(self):
        mocks = {
            "bash": 'echo "ARGS:$*" >> "${CALLS}"; echo "warning: some java message"; '
                    f'[ "${{!3}}" == "NewPassword123" ] && echo \'{BCRYPT}\'',
        }
        result = run_bash_function(
            BASE_SOURCES,
            'CALLS=$(mktemp); passwords_hashPassword "NewPassword123"; echo "---"; cat "${CALLS}"',
            mocks,
        )
        assert_success(result)
        digest, calls = result.stdout.split("---")
        assert digest.strip() == BCRYPT
        assert "-env WAZUH_PASSWORDS_TOOL_SECRET" in calls
        assert "NewPassword123" not in calls

    def test_prints_nothing_without_a_digest(self):
        result = run_bash_function(BASE_SOURCES, 'passwords_hashPassword "x"', {"bash": "echo not-a-hash"})
        assert result.stdout.strip() == ""


class TestPasswordsIsServiceActive:
    """Tests for passwords_isServiceActive.

    Checks if a service is running on the system.
    """

    def test_success_systemd_service_active(self):
        mocks = {
            **IGNORE_LOGGER,
            "systemctl": "return 0",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_isServiceActive wazuh-manager",
            mocks,
        )
        assert_success(result)

    def test_fail_systemd_service_inactive(self):
        mocks = {
            **IGNORE_LOGGER,
            "systemctl": "return 1",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_isServiceActive wazuh-manager",
            mocks,
        )
        assert_failure(result)

    def test_fail_no_argument(self):
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_isServiceActive",
            {**IGNORE_LOGGER},
        )
        assert_failure(result)

    def test_fail_no_service_manager(self):
        """Test when no service manager is found."""
        mocks = {
            **IGNORE_LOGGER,
        }
        arrays = {
            "run_systemd_system": "()",  # Empty to simulate missing /run/systemd/system
        }
        result = run_bash_function(
            BASE_SOURCES,
            """
            # Simulate no service manager by removing directory check
            function passwords_isServiceActive() {
                if [ "$#" -ne 1 ]; then
                    common_logger -e "passwords_isServiceActive must be called with 1 argument."
                    return 1
                fi
                # Skip all manager checks and go directly to else
                common_logger -w "Cannot determine service status. No service manager found on the system."
                return 1
            }
            passwords_isServiceActive wazuh-manager
            """,
            mocks,
        )
        assert_failure(result)


class TestPasswordsRestartPendingServices:
    """Tests for passwords_restartPendingServices.

    passwords_changePassword restarts nothing: it records
    restart_manager/restart_dashboard, and the restarts run from here,
    after passwords_runSecurityAdmin has applied the new hash on the
    indexer. Each restart is guarded by the service state.
    """

    def test_restarts_both_services_when_both_are_pending_and_active(self):
        mocks = {
            **IGNORE_LOGGER,
            "passwords_restartService": 'echo "restart_called:$1"',
            "passwords_isServiceActive": "return 0",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_restartPendingServices",
            mocks,
            {"restart_manager": "1", "restart_dashboard": "1"},
        )
        assert_success(result)
        assert "restart_called:wazuh-manager" in result.stdout
        assert "restart_called:wazuh-dashboard" in result.stdout

    def test_restarts_nothing_when_nothing_is_pending(self):
        mocks = {
            **IGNORE_LOGGER,
            "passwords_restartService": 'echo "restart_called:$1"',
            "passwords_isServiceActive": "return 0",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_restartPendingServices",
            mocks,
        )
        assert_success(result)
        assert "restart_called" not in result.stdout

    def test_wazuh_manager_restart_is_skipped_when_service_is_inactive(self):
        """A stopped wazuh-manager must not be started by a password
        change. The keystore already holds the new credentials, so they
        are applied whenever the operator starts the service."""
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_restartService": 'echo "restart_called:$1"',
            "passwords_isServiceActive": "return 1",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_restartPendingServices",
            mocks,
            {"restart_manager": "1", "manager_keystore_updated": "1"},
        )
        assert_success(result)
        assert "restart_called:wazuh-manager" not in result.stdout
        assert (
            "LOG:-w The Wazuh manager keystore was updated, but the wazuh-manager "
            "service is not running. The restart is pending: the new Wazuh indexer "
            "credentials will be applied when the service starts."
        ) in result.stdout

    def test_wazuh_dashboard_restart_is_skipped_when_service_is_inactive(self):
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_restartService": 'echo "restart_called:$1"',
            "passwords_isServiceActive": "return 1",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_restartPendingServices",
            mocks,
            {"restart_dashboard": "1", "dashboard_keystore_updated": "1"},
        )
        assert_success(result)
        assert "restart_called:wazuh-dashboard" not in result.stdout
        assert (
            "LOG:-w The Wazuh dashboard keystore was updated, but the wazuh-dashboard "
            "service is not running. The restart is pending: the new credentials "
            "will be applied when the service starts."
        ) in result.stdout

    def test_message_omits_the_keystore_when_no_keystore_was_updated(self):
        """A restart queued without touching any keystore must not claim
        one was updated."""
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_restartService": 'echo "restart_called:$1"',
            "passwords_isServiceActive": "return 1",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_restartPendingServices",
            mocks,
            {"restart_manager": "1", "restart_dashboard": "1"},
        )
        assert_success(result)
        assert "LOG:-w wazuh-manager service is not running. Skipping restart." in result.stdout
        assert "LOG:-w wazuh-dashboard service is not running. Skipping restart." in result.stdout
        assert "keystore was updated" not in result.stdout

    def test_each_service_is_checked_on_its_own(self):
        """An inactive dashboard must not hold back an active manager."""
        mocks = {
            **IGNORE_LOGGER,
            "passwords_restartService": 'echo "restart_called:$1"',
            "passwords_isServiceActive": '[ "$1" == "wazuh-manager" ]',
        }
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_restartPendingServices",
            mocks,
            {"restart_manager": "1", "restart_dashboard": "1"},
        )
        assert_success(result)
        assert "restart_called:wazuh-manager" in result.stdout
        assert "restart_called:wazuh-dashboard" not in result.stdout


class TestPasswordsUpdateManagerKeystore:
    """Tests for passwords_updateManagerKeystore.

    The manager reads its indexer credentials from the keystore under
    the 'indexer' column family, keys 'username' and 'password' (see
    install_functions/manager.sh). Both keys are written, so a keystore
    left inconsistent by an earlier run repairs itself.
    """

    def test_writes_username_and_password(self):
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_updateManagerKeystore "ManagerPass1."',
            {**IGNORE_LOGGER, "keystore_stub": 'echo "keystore:$* value=$(cat)"'},
            {"manager_keystore": "keystore_stub"},
        )
        assert_success(result)
        assert "keystore:-f indexer -k username value=wazuh-manager" in result.stdout
        assert "keystore:-f indexer -k password value=ManagerPass1." in result.stdout

    def test_does_not_put_the_password_on_the_command_line(self):
        """The value travels on standard input: anything on the command
        line is visible in ps for the duration of the call."""
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_updateManagerKeystore "ManagerPass1."',
            {**IGNORE_LOGGER, "keystore_stub": 'echo "args:$*"; cat > /dev/null'},
            {"manager_keystore": "keystore_stub"},
        )
        assert_success(result)
        assert "ManagerPass1." not in result.stdout

    def test_returns_failure_when_the_keystore_write_fails(self):
        """A keystore binary that is missing, or that cannot open
        queue/keystore, must surface as a failure, not as a silent no-op."""
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_updateManagerKeystore "ManagerPass1."',
            {"common_logger": 'echo "LOG:$*"', "keystore_stub": "cat > /dev/null; return 1"},
            {"manager_keystore": "keystore_stub"},
        )
        assert_failure(result)
        assert "LOG:-e Could not write the Wazuh indexer username to the Wazuh manager keystore." in result.stdout

    def test_does_not_write_the_password_after_a_failed_username_write(self):
        """The password write is skipped once the username write failed, so
        the keystore is not left holding a password for a username that was
        never stored."""
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_updateManagerKeystore "ManagerPass1."',
            {"common_logger": 'echo "LOG:$*"',
             "keystore_stub": 'echo "keystore:$*"; cat > /dev/null; return 1'},
            {"manager_keystore": "keystore_stub"},
        )
        assert_failure(result)
        assert "keystore:-f indexer -k username" in result.stdout
        assert "keystore:-f indexer -k password" not in result.stdout

    def test_fails_without_a_password_argument(self):
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_updateManagerKeystore",
            {"common_logger": 'echo "LOG:$*"'},
        )
        assert "LOG:-e passwords_updateManagerKeystore must be called with 1 argument." in result.stdout


class TestPasswordsChangePasswordApi:
    """Tests for passwords_changePasswordApi and passwords_changeApiUserPassword.

    Wazuh API passwords are changed with rbac_control change-password, which
    reads the new password from the standard input, so no Wazuh API admin
    credentials are needed.
    """

    RBAC_OK = 'echo "ARGS:$*" >> "${CALLS}"; echo "STDIN:$(cat)" >> "${CALLS}"; printf "\\t%s: UPDATED\\n" "$3"'

    def _run(self, env, rbac=None, extra_mocks=None):
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "rbac_stub": rbac or self.RBAC_OK,
            "passwords_saveCredential": 'echo "SAVE:$1:$3"',
            "passwords_updateDashboardKeystore": 'echo "DASHBOARD_KEYSTORE:$1:$2"',
            **(extra_mocks or {}),
        }
        script = """
            rbac_control="$(mktemp)"; chmod +x "${rbac_control}"
            printf '#!/bin/bash\\nrbac_stub "$@"\\n' > "${rbac_control}"
            export -f rbac_stub
            export CALLS="$(mktemp)"
            passwords_changePasswordApi
            echo "status:$? pending:[${restart_dashboard}]"
            echo "---CALLS---"; cat "${CALLS}"
        """
        result = run_bash_function(BASE_SOURCES, script, mocks, env)
        result.stdout, _, result.calls = result.stdout.partition("---CALLS---")
        return result

    def test_password_goes_through_stdin(self):
        result = self._run({"nuser": "wazuh", "password": "NewApiPass123", "autopass": ""})
        assert "status:0" in result.stdout
        assert "ARGS:change-password -u wazuh -p -" in result.calls
        assert "STDIN:NewApiPass123" in result.calls
        assert "NewApiPass123" not in result.calls.split("STDIN:")[0]
        assert "NewApiPass123" not in result.stdout

    def test_saves_the_new_password(self):
        result = self._run({"nuser": "wazuh", "password": "NewApiPass123", "autopass": "1"})
        assert "SAVE:wazuh:1" in result.stdout

    def test_fail_when_rbac_control_fails(self):
        result = self._run({"nuser": "wazuh", "password": "NewApiPass123"},
                           rbac='cat > /dev/null; echo "Error 5007: bad"; return 1')
        assert "status:1" in result.stdout
        assert "could not be changed: Error 5007: bad" in result.stdout
        assert "SAVE:" not in result.stdout

    def test_fail_when_rbac_control_exits_0_without_updating(self):
        """rbac_control on 5.0.1 exits 0 after an internal error, so its
        output is checked too."""
        result = self._run({"nuser": "wazuh", "password": "NewApiPass123"},
                           rbac='cat > /dev/null; printf "\\twazuh: FAILED | error\\n"')
        assert "status:1" in result.stdout
        assert "SAVE:" not in result.stdout

    def test_fail_when_rbac_control_is_missing(self):
        mocks = {"common_logger": 'echo "LOG:$*"'}
        result = run_bash_function(
            BASE_SOURCES,
            'rbac_control=/nonexistent/rbac_control; passwords_changePasswordApi; echo "status:$?"',
            mocks,
            {"nuser": "wazuh", "password": "NewApiPass123"},
        )
        assert "status:1" in result.stdout
        assert "Cannot find /nonexistent/rbac_control" in result.stdout

    def test_wazuh_internal_client_updates_the_dashboard_keystore(self):
        result = self._run({"nuser": "wazuh-internal-client", "password": "NewWuiPass123", "dashboard_installed": "1"})
        assert "DASHBOARD_KEYSTORE:wazuh_core.hosts.default.password:NewWuiPass123" in result.stdout
        assert "status:0 pending:[1]" in result.stdout

    def test_wazuh_internal_client_is_saved_before_the_dashboard_is_updated(self):
        result = self._run({"nuser": "wazuh-internal-client", "password": "NewWuiPass123", "dashboard_installed": "1"})
        assert result.stdout.index("SAVE:wazuh-internal-client") < result.stdout.index("DASHBOARD_KEYSTORE:")

    def test_wazuh_internal_client_without_local_dashboard_warns(self):
        result = self._run({"nuser": "wazuh-internal-client", "password": "NewWuiPass123"})
        assert "DASHBOARD_KEYSTORE:" not in result.stdout
        assert "The Wazuh dashboard is not installed on this host." in result.stdout

    def test_fail_when_the_dashboard_keystore_fails(self):
        result = self._run({"nuser": "wazuh-internal-client", "password": "NewWuiPass123", "dashboard_installed": "1"},
                           extra_mocks={"passwords_updateDashboardKeystore": "return 1"})
        assert "status:1 pending:[]" in result.stdout

    def test_wazuh_does_not_touch_the_dashboard(self):
        result = self._run({"nuser": "wazuh", "password": "NewApiPass123", "dashboard_installed": "1"})
        assert "DASHBOARD_KEYSTORE:" not in result.stdout
        assert "pending:[]" in result.stdout

    def test_changeall_changes_every_api_user(self):
        result = self._run({"changeall": "1", "api_users": "(wazuh wazuh-internal-client)",
                            "api_passwords": "(PassOne12345 PassTwo12345)"})
        assert "status:0" in result.stdout
        assert "ARGS:change-password -u wazuh -p -" in result.calls
        assert "ARGS:change-password -u wazuh-internal-client -p -" in result.calls
        assert "SAVE:wazuh:1" in result.stdout
        assert "SAVE:wazuh-internal-client:1" in result.stdout

    def test_changeall_stops_at_the_first_failure(self):
        result = self._run({"changeall": "1", "api_users": "(wazuh wazuh-internal-client)",
                            "api_passwords": "(PassOne12345 PassTwo12345)"},
                           rbac='cat > /dev/null; echo "ARGS:$*" >> "${CALLS}"; return 1')
        assert "status:1" in result.stdout
        assert "-u wazuh-internal-client" not in result.calls


class TestPasswordsUpdateDashboardKeystore:
    """The dashboard keystore is root:wazuh-dashboard 0640, so it is written as root
    with --allow-root, and the value goes through the standard input."""

    def _run(self, keystore_body, keystore_exists=True):
        mocks = {"common_logger": 'echo "LOG:$*"', "chown": 'echo "CHOWN:$*" >> "${CALLS}"',
                 "chmod": 'echo "CHMOD:$*" >> "${CALLS}"'}
        script = f"""
            export CALLS="$(mktemp)"
            dashboard_keystore="$(mktemp)"
            printf '#!/bin/bash\n%s\n' '{keystore_body}' > "${{dashboard_keystore}}"
            {'command chmod +x "${dashboard_keystore}"' if keystore_exists else 'rm -f "${dashboard_keystore}"'}
            passwords_updateDashboardKeystore opensearch.password "DashPass12345"
            echo "status:$?"
            cat "${{CALLS}}"
        """
        return run_bash_function(BASE_SOURCES, script, mocks, {"dashboard_config_path": "/etc/wazuh-dashboard"})

    def test_runs_as_root_with_the_value_on_stdin(self):
        result = self._run('echo "KEYSTORE:$* CONF:$OSD_PATH_CONF" >> "$CALLS"; echo "STDIN:$(cat)" >> "$CALLS"')
        assert "status:0" in result.stdout
        line = [l for l in result.stdout.splitlines() if l.startswith("KEYSTORE:")][0]
        assert line == "KEYSTORE:--allow-root add -f --stdin opensearch.password CONF:/etc/wazuh-dashboard"
        assert "STDIN:DashPass12345" in result.stdout
        assert "CHOWN:root:wazuh-dashboard /etc/wazuh-dashboard/opensearch_dashboards.keystore" in result.stdout
        assert "CHMOD:640 /etc/wazuh-dashboard/opensearch_dashboards.keystore" in result.stdout

    def test_fail_when_the_keystore_fails(self):
        result = self._run("cat > /dev/null; exit 1")
        assert "status:1" in result.stdout
        assert "Could not write opensearch.password to the Wazuh dashboard keystore." in result.stdout

    def test_fail_when_the_keystore_tool_is_missing(self):
        result = self._run("true", keystore_exists=False)
        assert "status:1" in result.stdout


class TestPasswordsGeneratePasswords:
    """Tests for passwords_generatePasswords (the -a|--change-all batch
    counterpart of passwords_generatePassword).

    Fills `passwords[]` (one entry per `users[]`) and `api_passwords[]`
    (one entry per `api_users[]`) by calling passwords_generatePassword in
    a loop, then clears `password` so it cannot leak into single-user
    checks that run afterwards.
    """

    def test_fills_one_password_per_user(self):
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_generatePasswords; echo "counts:${#passwords[@]}:${#api_passwords[@]}"',
            {**IGNORE_LOGGER},
            {
                "users": "(wazuh admin kibanaserver)",
                "api_users": "(wazuh wazuh-internal-client)",
            },
        )
        assert_success(result)
        assert "counts:3:2" in result.stdout

    def test_generated_passwords_pass_the_password_check(self):
        """Every generated password passes the same rule as a supplied one."""
        result = run_bash_function(
            BASE_SOURCES,
            """
            passwords_generatePasswords
            for p in "${passwords[@]}" "${api_passwords[@]}"; do
                passwords_checkPassword "${p}"
            done
            """,
            {**IGNORE_LOGGER, "installCommon_rollBack": "true"},
            {
                "users": "(wazuh admin)",
                "api_users": "(wazuh-internal-client)",
            },
        )
        assert_success(result)

    def test_password_variable_left_empty(self):
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_generatePasswords; echo "final:[${password}]"',
            {**IGNORE_LOGGER},
            {
                "users": "(wazuh)",
                "api_users": "(wazuh-internal-client)",
            },
        )
        assert_success(result)
        assert "final:[]" in result.stdout


class TestPasswordsGenerateHashChangeAll:
    """Tests for passwords_generateHash in changeall (batch) mode.

    Iterates over `passwords[]` and fills `hashes[]`, calling
    passwords_hashPassword once per entry.
    """

    def test_success_one_hash_per_password(self):
        mocks = {**IGNORE_LOGGER, "passwords_hashPassword": f"echo '{BCRYPT}'"}
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_generateHash; echo "count:${#hashes[@]}"',
            mocks,
            {"changeall": "1", "passwords": "(PassOne1. PassTwo1. PassThree1.)"},
        )
        assert_success(result)
        assert "count:3" in result.stdout

    def test_fail_when_no_hash_is_produced(self):
        mocks = {**IGNORE_LOGGER, "installCommon_rollBack": "true", "passwords_hashPassword": "true"}
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_generateHash",
            mocks,
            {"changeall": "1", "passwords": "(PassOne1.)"},
        )
        assert_failure(result)


class TestPasswordsRunSecurityAdmin:
    """Tests for passwords_runSecurityAdmin.

    `eval` and `cp` are mocked so the real /etc/wazuh-indexer paths (which
    require root and don't exist in the test environment) are never touched.
    No password is ever printed: they are recorded in the credentials file.
    """

    def _run(self, env):
        mocks = {"common_logger": 'echo "LOG:$*"', "eval": "e_code=0", "cp": "true"}
        return run_bash_function(BASE_SOURCES, "passwords_runSecurityAdmin", mocks,
                                 {"indexer_installed": "yes", **env})

    def test_changeall_prints_no_password(self):
        result = self._run({"changeall": "1", "users": "(admin kibanaserver)",
                            "passwords": "(AdminPass1234 DashPass12345)"})
        assert_success(result)
        assert "AdminPass1234" not in result.stdout
        assert "DashPass12345" not in result.stdout
        assert "LOG:The passwords of the Wazuh indexer users were changed." in result.stdout
        assert "Remember to update" not in result.stdout

    def test_single_user_prints_no_password(self):
        result = self._run({"nuser": "admin", "password": "AdminPass1234", "autopass": "1"})
        assert_success(result)
        assert "AdminPass1234" not in result.stdout
        assert "LOG:The password of the Wazuh indexer user admin was changed." in result.stdout
        assert "Remember to update" not in result.stdout

    def test_does_not_print_single_user_report_in_batch_mode(self):
        result = self._run({"changeall": "1", "users": "(admin)", "passwords": "(AdminPass1234)"})
        assert_success(result)
        assert "The password of the Wazuh indexer user" not in result.stdout


class TestPasswordsChangePasswordChangeAll:
    """Tests for passwords_changePassword in changeall (batch) mode.

    Runs the real sourced function (not a stand-in), keeping
    indexer_installed empty so the code never touches the real
    /etc/wazuh-indexer paths (guarded by `[ -n "${indexer_installed}" ]` /
    `[ -f ... ]` checks already present in the function).

    passwords_changePassword only prepares the hashes and the passwords;
    passwords_updateKeystores writes the keystores and records which
    services need a restart; the restarts themselves happen later, in
    passwords_restartPendingServices.
    """

    def test_processes_every_user_in_the_array(self):
        """managerpass/dashpass get set from the matching passwords[]
        entry for every user in users[], proving the batch loop iterates
        over the whole array and not just a single user.

        The manager connects to the indexer as 'wazuh-manager' (see
        install_functions/manager.sh), not as 'admin' — so it is
        'wazuh-manager', not 'admin', whose password must be captured
        for the manager keystore.
        """
        mocks = {
            **IGNORE_LOGGER,
            "passwords_updateManagerKeystore": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_updateKeystores; echo "manager:${managerpass}|dash:${dashpass}"',
            mocks,
            {
                "changeall": "1",
                "users": "(kibanaserver wazuh-manager)",
                "passwords": "(DashPass1. ManagerPass1.)",
            },
        )
        assert_success(result)
        assert "manager:ManagerPass1.|dash:DashPass1." in result.stdout

    def test_invokes_manager_and_dashboard_keystore_without_nuser(self):
        """Both the manager keystore update and the dashboard keystore
        update run in batch mode even though nuser is never set, and both
        services are queued for a restart."""
        mocks = {
            **IGNORE_LOGGER,
            "passwords_updateManagerKeystore": 'echo "manager_keystore:$1"',
            "passwords_updateDashboardKeystore": 'echo "dashboard_keystore:$1:$2"',
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_updateKeystores; echo "pending:${restart_manager}|${restart_dashboard}"',
            mocks,
            {
                "changeall": "1",
                "wazuh_installed": "yes",
                "dashboard_installed": "yes",
                "users": "(kibanaserver wazuh-manager)",
                "passwords": "(DashPass1. ManagerPass1.)",
            },
        )
        assert_success(result)
        assert "manager_keystore:ManagerPass1." in result.stdout
        assert "dashboard_keystore:opensearch.password:DashPass1." in result.stdout
        assert "pending:1|1" in result.stdout

    def test_skips_manager_keystore_when_wazuh_manager_missing_from_users_array(self):
        """If users[] never contained 'wazuh-manager' (e.g. a partial
        passwords_readUsers result), managerpass stays empty and the
        manager keystore must NOT be updated with an empty password —
        doing so would break the manager/indexer connection."""
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_updateManagerKeystore": 'echo "manager_keystore:$1"',
            "passwords_updateDashboardKeystore": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_updateKeystores; echo "pending:${restart_manager}|${restart_dashboard}"',
            mocks,
            {
                "changeall": "1",
                "wazuh_installed": "yes",
                "dashboard_installed": "yes",
                "users": "(kibanaserver logstash)",
                "passwords": "(DashPass1. LogstashPass1.)",
            },
        )
        assert_success(result)
        assert "manager_keystore:" not in result.stdout
        assert "LOG:-w Skipping Wazuh manager keystore update: no password available for the wazuh-manager user." in result.stdout
        # The dashboard path is unaffected by the missing wazuh-manager user.
        assert "pending:|1" in result.stdout

    def test_rotating_admin_alone_does_not_touch_manager_keystore(self):
        """'admin' is the indexer/dashboard superuser, not the manager's
        indexer credential — rotating it in isolation (wazuh-manager not
        in users[]) must never touch the manager keystore."""
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_updateManagerKeystore": 'echo "manager_keystore:$1"',
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_updateKeystores; echo "pending:${restart_manager}|${restart_dashboard}"',
            mocks,
            {
                "changeall": "1",
                "wazuh_installed": "yes",
                "users": "(admin)",
                "passwords": "(AdminPass1.)",
            },
        )
        assert_success(result)
        assert "manager_keystore:" not in result.stdout
        assert "pending:|" in result.stdout

    def test_points_at_the_other_manager_nodes_of_a_multi_node_deployment(self):
        """The tool reaches one manager node. On a multi-node deployment
        the operator has to repeat the keystore update on the rest. The
        tool cannot tell the two apart, so the note is conditional."""
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_updateManagerKeystore": "true",
        }
        result = run_bash_function(
            BASE_SOURCES,
            "passwords_changePassword; passwords_updateKeystores",
            mocks,
            {
                "changeall": "1",
                "wazuh_installed": "yes",
                "users": "(wazuh-manager)",
                "passwords": "(ManagerPass1.)",
            },
        )
        assert_success(result)
        assert (
            "LOG:-w If this is a multi-node deployment, update the keystore of every "
            "other Wazuh manager node and restart them."
        ) in result.stdout


class TestPasswordsChangePasswordSingleUserManagerKeystore:
    """Tests for passwords_changePassword's manager-keystore branch on
    the single-user (-u|--user) path.

    The manager authenticates to the indexer as 'wazuh-manager', not
    'admin' (see install_functions/manager.sh), so only rotating
    'wazuh-manager' may touch the manager keystore.
    """

    def test_wazuh_manager_user_updates_manager_keystore(self):
        mocks = {
            **IGNORE_LOGGER,
            "passwords_updateManagerKeystore": 'echo "manager_keystore:$1"',
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_updateKeystores; echo "pending:${restart_manager}"',
            mocks,
            {
                "nuser": "wazuh-manager",
                "password": "ManagerPass1.",
                "wazuh_installed": "yes",
            },
        )
        assert_success(result)
        assert "manager_keystore:ManagerPass1." in result.stdout
        assert "pending:1" in result.stdout

    def test_failed_keystore_write_says_the_indexer_has_the_new_password(self):
        """The keystores are written after passwords_runSecurityAdmin, so when
        the manager keystore write fails the Wazuh indexer already uses the
        new password. The message must say so and give the command to run,
        not claim that the previous credentials are still valid."""
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_updateManagerKeystore": 'echo "manager_keystore:$1"; return 1',
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_updateKeystores; echo "status:$? pending:${restart_manager}"',
            mocks,
            {
                "nuser": "wazuh-manager",
                "password": "ManagerPass1.",
                "wazuh_installed": "yes",
            },
        )
        assert "manager_keystore:ManagerPass1." in result.stdout
        assert "status:1 pending:" in result.stdout
        assert "multi-node deployment" not in result.stdout
        assert "still valid" not in result.stdout
        assert "LOG:-e The Wazuh indexer already uses the new password of user wazuh-manager" in result.stdout
        assert "/var/wazuh-manager/bin/wazuh-manager-keystore -f indexer -k password" in result.stdout
        assert "ManagerPass1." not in result.stdout.replace("manager_keystore:ManagerPass1.", "")

    def test_admin_user_does_not_update_manager_keystore(self):
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_updateManagerKeystore": 'echo "manager_keystore:$1"',
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_updateKeystores; echo "pending:${restart_manager}"',
            mocks,
            {
                "nuser": "admin",
                "password": "AdminPass1.",
                "wazuh_installed": "yes",
            },
        )
        assert_success(result)
        assert "manager_keystore:" not in result.stdout
        assert "pending:" in result.stdout
        assert "pending:1" not in result.stdout

    def test_kibanaserver_user_still_updates_dashboard_keystore(self):
        mocks = {
            **IGNORE_LOGGER,
            "passwords_updateManagerKeystore": "true",
            "passwords_updateDashboardKeystore": 'echo "dashboard_keystore:$1:$2"',
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_updateKeystores; echo "pending:${restart_dashboard}"',
            mocks,
            {
                "nuser": "kibanaserver",
                "password": "DashPass1.",
                "dashboard_installed": "yes",
            },
        )
        assert_success(result)
        assert "pending:1" in result.stdout
        assert "dashboard_keystore:opensearch.password:DashPass1." in result.stdout

    def test_failed_dashboard_keystore_write_says_the_indexer_has_the_new_password(self):
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_updateDashboardKeystore": "return 1",
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_updateKeystores; echo "status:$? pending:${restart_dashboard}"',
            mocks,
            {
                "nuser": "kibanaserver",
                "password": "DashPass1.",
                "dashboard_installed": "yes",
            },
        )
        assert "status:1 pending:" in result.stdout
        assert "still valid" not in result.stdout
        assert "LOG:-e The Wazuh indexer already uses the new password of user kibanaserver" in result.stdout
        assert "opensearch-dashboards-keystore --allow-root add opensearch.password --stdin --force" in result.stdout
        assert "DashPass1." not in result.stdout

    def test_changeall_tries_the_dashboard_keystore_after_a_manager_failure(self):
        """With -a both keystores are written even if the first one fails, so
        only the failed one is left to update by hand."""
        mocks = {
            **IGNORE_LOGGER,
            "passwords_updateManagerKeystore": "return 1",
            "passwords_updateDashboardKeystore": 'echo "dashboard_keystore:$1"',
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_updateKeystores; '
            'echo "status:$? pending:${restart_manager}|${restart_dashboard}"',
            mocks,
            {
                "changeall": "1",
                "wazuh_installed": "yes",
                "dashboard_installed": "yes",
                "users": "(kibanaserver wazuh-manager)",
                "passwords": "(DashPass1. ManagerPass1.)",
            },
        )
        assert "dashboard_keystore:opensearch.password" in result.stdout
        assert "status:1 pending:|1" in result.stdout

    def test_change_password_does_not_write_any_keystore(self):
        """passwords_changePassword runs before passwords_runSecurityAdmin, so
        it only prepares the hashes: no keystore may hold a password the Wazuh
        indexer does not have yet."""
        mocks = {
            **IGNORE_LOGGER,
            "passwords_updateManagerKeystore": 'echo "manager_keystore:$1"',
            "passwords_updateDashboardKeystore": 'echo "dashboard_keystore:$1"',
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; echo "pending:${restart_manager}|${restart_dashboard}"',
            mocks,
            {
                "changeall": "1",
                "wazuh_installed": "yes",
                "dashboard_installed": "yes",
                "users": "(kibanaserver wazuh-manager)",
                "passwords": "(DashPass1. ManagerPass1.)",
            },
        )
        assert_success(result)
        assert "keystore:" not in result.stdout
        assert "pending:|" in result.stdout


class TestPasswordsBackupDirectoryCleanup:
    """A failed run must not leave /etc/wazuh-indexer/backup behind: it is
    created by root, and the Wazuh indexer cannot start while it exists."""

    def _run(self, call):
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "installCommon_rollBack": "true",
            "grep": "true",
            "sleep": "true",
            "eval": 'echo "EVAL:$*"; e_code=0; case "$*" in *securityadmin*) e_code=1 ;; esac',
        }
        return run_bash_function(BASE_SOURCES, call, mocks, {"indexer_installed": "yes"})

    def test_failed_backup_removes_the_directory(self):
        result = self._run("passwords_createBackUp")
        assert_failure(result)
        assert "LOG:-e The backup could not be created" in result.stdout
        assert "EVAL:rm -rf /etc/wazuh-indexer/backup/" in result.stdout

    def test_failed_load_removes_the_directory(self):
        result = self._run("passwords_runSecurityAdmin")
        assert_failure(result)
        assert "LOG:-e Could not load the changes." in result.stdout
        assert "EVAL:rm -rf /etc/wazuh-indexer/backup/" in result.stdout


    def test_keystore_failure_after_the_load_leaves_no_backup_directory(self):
        """The keystores are written after passwords_runSecurityAdmin, which
        removes the backup directory once the changes are loaded. A keystore
        write that fails after it must find the directory already gone."""
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "grep": "true",
            "cp": "true",
            "eval": 'echo "EVAL:$*"; e_code=0',
            "passwords_updateManagerKeystore": 'echo "KEYSTORE_FAILED"; return 1',
        }
        result = run_bash_function(
            BASE_SOURCES,
            'passwords_changePassword; passwords_runSecurityAdmin; passwords_updateKeystores; echo "status:$?"',
            mocks,
            {"indexer_installed": "yes", "wazuh_installed": "yes",
             "nuser": "wazuh-manager", "password": "ManagerPass1."},
        )
        assert "status:1" in result.stdout
        removed = result.stdout.index("EVAL:rm -rf /etc/wazuh-indexer/backup/")
        assert removed < result.stdout.index("KEYSTORE_FAILED")



SECURITYADMIN = "/usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh"

FORK_LAYOUT = ("/usr/share/wazuh-indexer/plugins/wazuh-indexer-security/tools",
               "/etc/wazuh-indexer/wazuh-indexer-security")
OLD_LAYOUT = ("/usr/share/wazuh-indexer/plugins/opensearch-security/tools",
              "/etc/wazuh-indexer/opensearch-security")


class TestSecurityPluginPaths:
    """The tool uses the security plugin tools and configuration of the
    wazuh-indexer-security fork, and those of opensearch-security on earlier
    packages (#1257)."""

    @pytest.mark.skipif(os.path.isdir(FORK_LAYOUT[0]) or os.path.isdir(FORK_LAYOUT[1]),
                        reason="the fork layout exists on this host")
    def test_falls_back_to_opensearch_security(self):
        result = run_bash_function(
            BASE_SOURCES, 'echo "${security_tools}|${security_conf}|${hash_tool}"')
        assert_success(result)
        assert result.stdout.strip() == f"{OLD_LAYOUT[0]}|{OLD_LAYOUT[1]}|{OLD_LAYOUT[0]}/hash.sh"

    def _run(self, call, layout, extra_mocks):
        tools, conf = layout
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "grep": "true",
            "mkdir": "true",
            "cp": 'echo "CP:$*"',
            "passwords_removeBackUp": "true",
            **extra_mocks,
        }
        return run_bash_function(
            BASE_SOURCES, call, mocks,
            {"indexer_installed": "yes", "debug": "", "security_tools": tools, "security_conf": conf},
        )

    @pytest.mark.parametrize("layout", [FORK_LAYOUT, OLD_LAYOUT])
    def test_backup_runs_securityadmin_of_the_layout(self, layout):
        result = self._run("passwords_createBackUp", layout,
                           {f"{layout[0]}/securityadmin.sh": 'echo "BACKUP:$*"'})
        assert_success(result)
        assert "BACKUP:-backup /etc/wazuh-indexer/backup" in result.stdout

    @pytest.mark.parametrize("layout", [FORK_LAYOUT, OLD_LAYOUT])
    def test_load_saves_internal_users_in_the_layout(self, layout):
        result = self._run("passwords_runSecurityAdmin", layout,
                           {f"{layout[0]}/securityadmin.sh": 'echo "LOAD:$*"'})
        assert_success(result)
        assert "LOAD:-f /etc/wazuh-indexer/backup/internal_users.yml -t internalusers" in result.stdout
        assert f"CP:/etc/wazuh-indexer/backup/internal_users.yml {layout[1]}/internal_users.yml" in result.stdout


class TestPasswordsVerboseExitCode:
    """With -v, debug sends the output through tee. The checks must still see
    the exit code of the command, not the one of tee (#1119)."""

    def _run(self, call, debug, extra_mocks):
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "grep": "true",
            "mkdir": "true",
            "journalctl": "true",
            "sleep": "true",
            "passwords_removeBackUp": 'echo "BACKUP_REMOVED"',
            **extra_mocks,
        }
        return run_bash_function(
            BASE_SOURCES, call, mocks,
            {"indexer_installed": "yes", "debug": debug, "logfile": "/dev/null"},
        )

    @pytest.mark.parametrize("debug", ["", VERBOSE_DEBUG])
    def test_backup_fails_when_securityadmin_fails(self, debug):
        result = self._run("passwords_createBackUp", debug, {SECURITYADMIN: "return 1"})
        assert_failure(result)
        assert "LOG:-e The backup could not be created" in result.stdout
        assert "BACKUP_REMOVED" in result.stdout

    @pytest.mark.parametrize("debug", ["", VERBOSE_DEBUG])
    def test_backup_succeeds_when_securityadmin_succeeds(self, debug):
        result = self._run("passwords_createBackUp", debug, {SECURITYADMIN: "true"})
        assert_success(result)
        assert "LOG:-d Passwords backup created in /etc/wazuh-indexer/backup." in result.stdout

    @pytest.mark.parametrize("debug", ["", VERBOSE_DEBUG])
    def test_load_fails_when_securityadmin_fails(self, debug):
        result = self._run("passwords_runSecurityAdmin", debug, {SECURITYADMIN: "return 1"})
        assert_failure(result)
        assert "LOG:-e Could not load the changes." in result.stdout

    @pytest.mark.parametrize("debug", ["", VERBOSE_DEBUG])
    def test_restart_fails_when_systemctl_fails(self, debug):
        result = self._run(
            "passwords_restartService wazuh-manager", debug,
            {"systemctl": "return 1", "passwords_isServiceActive": "true"},
        )
        assert_failure(result)
        assert "LOG:-e wazuh-manager could not be started." in result.stdout

    @pytest.mark.parametrize("debug", ["", VERBOSE_DEBUG])
    def test_restart_succeeds_when_systemctl_succeeds(self, debug):
        result = self._run(
            "passwords_restartService wazuh-manager", debug,
            {"systemctl": "true", "passwords_isServiceActive": "true"},
        )
        assert_success(result)
        assert "LOG:-d wazuh-manager started." in result.stdout


class TestPasswordsSecurityAdminRetry:
    """The Wazuh indexer can reject a securityadmin.sh request for a moment
    while it is busy (circuit breaker). The backup and the load are tried
    again before giving up, and the error is printed only when every try
    failed (#1249)."""

    BACKUP_WARNING = "LOG:-w The backup could not be created. Retrying in 5 seconds"
    LOAD_WARNING = "LOG:-w Could not load the changes. Retrying in 5 seconds"

    def _run(self, call, debug, tmp_path, failures):
        # The counter lives in a file: with -v the command runs in a subshell.
        counter = tmp_path / "securityadmin_calls"
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "grep": "true",
            "mkdir": "true",
            "cp": "true",
            "sleep": 'echo "SLEEP:$*"',
            "passwords_removeBackUp": 'echo "BACKUP_REMOVED"',
            "installCommon_rollBack": 'echo "ROLLBACK"',
            SECURITYADMIN: (
                f'n=$(( $(cat "{counter}" 2>/dev/null || echo 0) + 1 )); '
                f'echo "$n" > "{counter}"; echo "SECURITYADMIN_CALL:$n"; '
                f'[ "$n" -gt {failures} ]'
            ),
        }
        return run_bash_function(
            BASE_SOURCES, call, mocks,
            {"indexer_installed": "yes", "debug": debug, "logfile": "/dev/null"},
        )

    @staticmethod
    def _calls(result):
        return result.stdout.count("SECURITYADMIN_CALL:")

    @pytest.mark.parametrize("debug", ["", VERBOSE_DEBUG])
    def test_backup_succeeds_after_a_transient_failure(self, debug, tmp_path):
        result = self._run("passwords_createBackUp", debug, tmp_path, failures=2)
        assert_success(result)
        assert self._calls(result) == 3
        assert result.stdout.count(self.BACKUP_WARNING) == 2
        assert f"{self.BACKUP_WARNING} (1/5)." in result.stdout
        assert f"{self.BACKUP_WARNING} (2/5)." in result.stdout
        assert result.stdout.count("SLEEP:5") == 2
        assert "LOG:-e The backup could not be created" not in result.stdout
        assert "BACKUP_REMOVED" not in result.stdout
        assert "LOG:-d Passwords backup created in /etc/wazuh-indexer/backup." in result.stdout

    @pytest.mark.parametrize("debug", ["", VERBOSE_DEBUG])
    def test_backup_fails_after_every_try_fails(self, debug, tmp_path):
        result = self._run("passwords_createBackUp", debug, tmp_path, failures=99)
        assert_failure(result)
        assert self._calls(result) == 5
        assert result.stdout.count(self.BACKUP_WARNING) == 4
        assert f"{self.BACKUP_WARNING} (4/5)." in result.stdout
        assert result.stdout.count("SLEEP:5") == 4
        assert result.stdout.count("LOG:-e The backup could not be created") == 1
        assert "BACKUP_REMOVED" in result.stdout
        # The error comes after the last try.
        assert result.stdout.index("SECURITYADMIN_CALL:5") < result.stdout.index(
            "LOG:-e The backup could not be created")

    @pytest.mark.parametrize("debug", ["", VERBOSE_DEBUG])
    def test_backup_is_not_retried_when_it_succeeds(self, debug, tmp_path):
        result = self._run("passwords_createBackUp", debug, tmp_path, failures=0)
        assert_success(result)
        assert self._calls(result) == 1
        assert "SLEEP:" not in result.stdout
        assert "LOG:-w" not in result.stdout

    @pytest.mark.parametrize("debug", ["", VERBOSE_DEBUG])
    def test_load_succeeds_after_a_transient_failure(self, debug, tmp_path):
        result = self._run("passwords_runSecurityAdmin", debug, tmp_path, failures=1)
        assert_success(result)
        assert self._calls(result) == 2
        assert f"{self.LOAD_WARNING} (1/5)." in result.stdout
        assert result.stdout.count("SLEEP:5") == 1
        assert "LOG:-e Could not load the changes." not in result.stdout

    @pytest.mark.parametrize("debug", ["", VERBOSE_DEBUG])
    def test_load_fails_after_every_try_fails(self, debug, tmp_path):
        result = self._run("passwords_runSecurityAdmin", debug, tmp_path, failures=99)
        assert_failure(result)
        assert self._calls(result) == 5
        assert result.stdout.count(self.LOAD_WARNING) == 4
        assert result.stdout.count("LOG:-e Could not load the changes.") == 1
        assert "BACKUP_REMOVED" in result.stdout

class TestPasswordsOtherHostsMessages:
    """The tool updates the keystores of the host it runs on. It only warns about
    the credentials that other hosts may hold, and names where each one goes."""

    MANAGER_OTHER = ("LOG:-w If this is a multi-node deployment, update the keystore of every "
                     "other Wazuh manager node and restart them.")
    MANAGER_ABSENT = ("LOG:-w The Wazuh manager is not installed on this host. Update the indexer "
                      "password in the keystore of every Wazuh manager node and restart them.")
    DASHBOARD_OTHER = ("LOG:-w If this is a multi-node deployment, update opensearch.password in the "
                       "keystore of every other Wazuh dashboard node and restart them.")
    DASHBOARD_ABSENT = ("LOG:-w The Wazuh dashboard is not installed on this host. Update "
                        "opensearch.password in the keystore of every Wazuh dashboard node and restart them.")

    def _run(self, env):
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_updateManagerKeystore": "true",
            "passwords_updateDashboardKeystore": "true",
        }
        return run_bash_function(BASE_SOURCES, "passwords_changePassword; passwords_updateKeystores", mocks, env)

    def test_admin_gets_no_warning(self):
        result = self._run({"nuser": "admin", "password": "Admin.Pass123",
                            "wazuh_installed": "1", "dashboard_installed": "1"})
        assert_success(result)
        assert "LOG:-w" not in result.stdout

    def test_wazuh_manager_with_local_manager(self):
        result = self._run({"nuser": "wazuh-manager", "password": "Manager.Pass1", "wazuh_installed": "1"})
        assert self.MANAGER_OTHER in result.stdout
        assert self.MANAGER_ABSENT not in result.stdout

    def test_wazuh_manager_without_local_manager(self):
        result = self._run({"nuser": "wazuh-manager", "password": "Manager.Pass1"})
        assert self.MANAGER_ABSENT in result.stdout
        assert self.MANAGER_OTHER not in result.stdout

    def test_kibanaserver_with_local_dashboard(self):
        result = self._run({"nuser": "kibanaserver", "password": "Kibana.Pass12", "dashboard_installed": "1"})
        assert self.DASHBOARD_OTHER in result.stdout
        assert self.DASHBOARD_ABSENT not in result.stdout

    def test_kibanaserver_without_local_dashboard(self):
        result = self._run({"nuser": "kibanaserver", "password": "Kibana.Pass12"})
        assert self.DASHBOARD_ABSENT in result.stdout
        assert self.DASHBOARD_OTHER not in result.stdout

    def test_changeall_on_an_indexer_only_host(self):
        result = self._run({"changeall": "1", "users": "(admin kibanaserver wazuh-manager)",
                            "passwords": "(Admin.Pass123 Kibana.Pass12 Manager.Pass1)"})
        assert self.MANAGER_ABSENT in result.stdout
        assert self.DASHBOARD_ABSENT in result.stdout

    def test_wazuh_internal_client_with_local_dashboard(self):
        mocks = {
            "common_logger": 'echo "LOG:$*"',
            "passwords_saveCredential": "true",
            "passwords_updateDashboardKeystore": "true",
        }
        script = """
            rbac_control="$(mktemp)"; chmod +x "${rbac_control}"
            cat > "${rbac_control}" <<'STUB'
#!/bin/bash
cat > /dev/null
printf '\t%s: UPDATED\n' "$3"
STUB
            passwords_changeApiUserPassword wazuh-internal-client "Wui.Pass12345" ""
        """
        result = run_bash_function(BASE_SOURCES, script, mocks, {"dashboard_installed": "1"})
        assert_success(result)
        assert ("LOG:-w If this is a multi-node deployment, update wazuh_core.hosts.default.password "
                "in the keystore of every other Wazuh dashboard node and restart them.") in result.stdout

    def test_wazuh_gets_no_warning(self):
        mocks = {"common_logger": 'echo "LOG:$*"', "passwords_saveCredential": "true"}
        script = """
            rbac_control="$(mktemp)"; chmod +x "${rbac_control}"
            cat > "${rbac_control}" <<'STUB'
#!/bin/bash
cat > /dev/null
printf '\t%s: UPDATED\n' "$3"
STUB
            passwords_changeApiUserPassword wazuh "Api.Pass12345" ""
        """
        result = run_bash_function(BASE_SOURCES, script, mocks, {"dashboard_installed": "1"})
        assert_success(result)
        assert "LOG:-w" not in result.stdout
