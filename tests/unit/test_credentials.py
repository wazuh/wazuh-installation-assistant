"""
Unit tests for common_functions/credentials.sh

Covers: common_passwordValidate, common_passwordGenerate, common_envGet,
common_envSet, common_caGetDir, common_isRootOnly, common_caCheckDir,
common_caValidate, common_caEnsure
"""

import subprocess

import pytest

from tests.unit.conftest import assert_failure, assert_success, run_bash_function

LIB = "common_functions/credentials.sh"
CHARSET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.,_+:@%^=~-"
CHARSET_MESSAGE = "password must only contain characters from A-Z a-z 0-9 . , _ + : @ % ^ = ~ -"

OUTSIDE_CHARSET = [
    " ", "\t", "\x01", "\r", "\n",
    "*", "?", "!", '"', "'", "\\", "$", "`", "#", "/", "&", ";", "<", ">", "|",
    "(", ")", "[", "]", "{", "}",
    "ñ",        # n with tilde: two bytes in UTF-8
    "\U0001f600",    # an emoji: four bytes in UTF-8
]

# The tests do not run as root: the owner checks and changes are mocked.
ROOT_MOCKS = {"chown": "true", "stat": "echo 0"}
# Owner 1000 for the paths in NOT_ROOT and 0 for the rest. The real modes are used.
OWNER_MOCKS = {
    "chown": "true",
    "stat": 'if [ "$2" == "%u" ]; then case " ${NOT_ROOT} " in *" $3 "*) echo 1000 ;; *) echo 0 ;; esac; '
            'else command stat "$@"; fi',
}
NOT_OWNED_MESSAGE = "is not owned by root. If you did not create it, another user may have: remove it instead of changing its owner"
WRITABLE_MESSAGE = "must not be writable by group or others, so other users may have added files to it"


def validate(password: str) -> subprocess.CompletedProcess:
    # The value travels through the environment, never through the command line.
    return run_bash_function([LIB], 'common_passwordValidate "$PW"', env_vars={"PW": password})


class TestPasswordValidate:
    def test_accepts_the_whole_character_set(self):
        assert_success(validate("Aa1.,_+:@%^=~-"))

    @pytest.mark.parametrize("length", [12, 64])
    def test_accepts_the_length_boundaries(self, length):
        assert_success(validate("Aa1." + "b" * (length - 4)))

    @pytest.mark.parametrize("length", [11, 65])
    def test_rejects_lengths_outside_12_to_64(self, length):
        result = validate("Aa1." + "b" * (length - 4))
        assert_failure(result)
        assert "between 12 and 64 characters" in result.stderr

    @pytest.mark.parametrize("password,missing", [
        ("ABCDEFGHIJ1.", "lowercase letter"),
        ("abcdefghij1.", "uppercase letter"),
        ("Abcdefghijk.", "digit"),
        ("Abcdefghij12", "symbol from . , _ + : @ % ^ = ~ -"),
    ])
    def test_rejects_a_password_missing_one_class(self, password, missing):
        result = validate(password)
        assert_failure(result)
        assert f"at least one {missing}" in result.stderr

    @pytest.mark.parametrize("symbol", list(".,_+:@%^=~-"))
    def test_accepts_each_symbol_on_its_own(self, symbol):
        assert_success(validate(f"Abcdefghij1{symbol}"))

    @pytest.mark.parametrize("character", OUTSIDE_CHARSET, ids=lambda c: f"U+{ord(c):04X}")
    def test_rejects_every_character_outside_the_set(self, character):
        result = validate(f"Abcdefghij1{character}2")
        assert_failure(result)
        assert CHARSET_MESSAGE in result.stderr

    def test_never_prints_the_rejected_value(self):
        password = "Canary-Leak-123*"
        result = validate(password)
        assert_failure(result)
        assert password not in result.stdout
        assert password not in result.stderr


class TestPasswordGenerate:
    def test_generated_passwords_use_only_the_set_and_have_every_class(self):
        script = 'for i in 1 2 3 4 5 6 7 8 9 10; do p=$(common_passwordGenerate) || exit 1; ' \
                 'common_passwordValidate "$p" || exit 1; printf "%s\\n" "$p"; done'
        result = run_bash_function([LIB], script)
        assert_success(result)
        passwords = result.stdout.split()
        assert len(passwords) == 10
        for password in passwords:
            assert len(password) == 32
            assert set(password) <= set(CHARSET)
            assert any(c.islower() for c in password)
            assert any(c.isupper() for c in password)
            assert any(c.isdigit() for c in password)
            assert any(c in ".,_+:@%^=~-" for c in password)
        assert len(set(passwords)) == 10



class TestEnvGet:
    def test_reads_plain_and_quoted_values(self, tmp_path):
        env = tmp_path / "local.env"
        env.write_text('A_KEY=Plain1.value\nB_KEY="Quoted1.value"\nC_KEY=\'Single1.value\'\n')
        for key, value in (("A_KEY", "Plain1.value"), ("B_KEY", "Quoted1.value"), ("C_KEY", "Single1.value")):
            result = run_bash_function([LIB], f'common_envGet "{env}" {key}', mock_funcs=ROOT_MOCKS)
            assert_success(result)
            assert result.stdout == f"{value}\n"

    def test_the_last_value_wins(self, tmp_path):
        env = tmp_path / "local.env"
        env.write_text("A_KEY=first\nA_KEY=second\n")
        result = run_bash_function([LIB], f'common_envGet "{env}" A_KEY', mock_funcs=ROOT_MOCKS)
        assert result.stdout == "second\n"

    def test_returns_1_for_a_missing_key_or_file(self, tmp_path):
        env = tmp_path / "local.env"
        env.write_text("A_KEY=value\n")
        result = run_bash_function([LIB], f'common_envGet "{env}" B_KEY; echo "rc=$?"', mock_funcs=ROOT_MOCKS)
        assert "rc=1" in result.stdout
        result = run_bash_function([LIB], f'common_envGet "{tmp_path}/none.env" B_KEY; echo "rc=$?"', mock_funcs=ROOT_MOCKS)
        assert "rc=1" in result.stdout

    def test_returns_2_for_a_file_not_owned_by_root(self, tmp_path):
        env = tmp_path / "local.env"
        env.write_text("A_KEY=value\n")
        result = run_bash_function([LIB], f'common_envGet "{env}" A_KEY; echo "rc=$?"', mock_funcs={"stat": "echo 1000"})
        assert "rc=2" in result.stdout
        assert "value" not in result.stdout.replace("rc=2", "")

    def test_returns_2_for_a_link(self, tmp_path):
        target = tmp_path / "target.env"
        target.write_text("A_KEY=value\n")
        (tmp_path / "local.env").symlink_to(target)
        result = run_bash_function([LIB], f'common_envGet "{tmp_path}/local.env" A_KEY; echo "rc=$?"', mock_funcs=ROOT_MOCKS)
        assert "rc=2" in result.stdout


class TestEnvSet:
    def test_creates_the_file_with_mode_600(self, tmp_path):
        env = tmp_path / "local.env"
        result = run_bash_function([LIB], f'common_envSet "{env}" A_KEY "Aa1.value-one"', mock_funcs=ROOT_MOCKS)
        assert_success(result)
        assert env.read_text() == "A_KEY=Aa1.value-one\n"
        assert oct(env.stat().st_mode & 0o777) == "0o600"

    def test_replaces_a_key_in_its_line_and_keeps_the_others(self, tmp_path):
        env = tmp_path / "local.env"
        env.write_text("A_KEY=old\nB_KEY=other\nC_KEY=last\n")
        result = run_bash_function([LIB], f'common_envSet "{env}" B_KEY "New.Value-1=x"', mock_funcs=ROOT_MOCKS)
        assert_success(result)
        assert env.read_text() == "A_KEY=old\nB_KEY=New.Value-1=x\nC_KEY=last\n"

    def test_adds_a_new_key_at_the_end(self, tmp_path):
        env = tmp_path / "local.env"
        env.write_text("A_KEY=old\n")
        result = run_bash_function([LIB], f'common_envSet "{env}" B_KEY new', mock_funcs=ROOT_MOCKS)
        assert_success(result)
        assert env.read_text() == "A_KEY=old\nB_KEY=new\n"

    def test_refuses_a_link(self, tmp_path):
        target = tmp_path / "target.env"
        target.write_text("")
        (tmp_path / "local.env").symlink_to(target)
        result = run_bash_function([LIB], f'common_envSet "{tmp_path}/local.env" A_KEY value', mock_funcs=ROOT_MOCKS)
        assert_failure(result)
        assert target.read_text() == ""

    def test_leaves_no_temporary_file(self, tmp_path):
        env = tmp_path / "local.env"
        run_bash_function([LIB], f'common_envSet "{env}" A_KEY value', mock_funcs=ROOT_MOCKS)
        assert [p.name for p in tmp_path.iterdir()] == ["local.env"]


class TestCaGetDir:
    def test_default_is_wazuh_ca_next_to_the_tool(self):
        result = run_bash_function([LIB], "common_caGetDir", env_vars={"base_path": "/opt/tools", "WAZUH_CA_DIR": ""})
        assert result.stdout == "/opt/tools/wazuh-ca\n"

    def test_wazuh_ca_dir_overrides_it(self):
        result = run_bash_function([LIB], "common_caGetDir", env_vars={"base_path": "/opt/tools", "WAZUH_CA_DIR": "/srv/ca"})
        assert result.stdout == "/srv/ca\n"

    def test_refuses_a_relative_path(self):
        result = run_bash_function([LIB], "common_caGetDir", env_vars={"WAZUH_CA_DIR": "ca"})
        assert_failure(result)


class TestCaEnsureAndValidate:
    def test_creates_a_ca_and_validates_it(self, tmp_path):
        ca = tmp_path / "ca"
        result = run_bash_function([LIB], f'common_caEnsure "{ca}" && common_caValidate "{ca}"', mock_funcs=ROOT_MOCKS)
        assert_success(result)
        assert oct(ca.stat().st_mode & 0o777) == "0o700"
        assert oct((ca / "root-ca.key").stat().st_mode & 0o777) == "0o400"
        assert oct((ca / "root-ca.pem").stat().st_mode & 0o777) == "0o644"
        text = subprocess.run(["openssl", "x509", "-in", str(ca / "root-ca.pem"), "-noout", "-text"],
                              capture_output=True, text=True).stdout
        assert "CA:TRUE" in text
        assert "Certificate Sign" in text

    def test_never_replaces_an_existing_ca(self, tmp_path):
        ca = tmp_path / "ca"
        run_bash_function([LIB], f'common_caEnsure "{ca}"', mock_funcs=ROOT_MOCKS)
        before = (ca / "root-ca.pem").read_bytes()
        result = run_bash_function([LIB], f'common_caEnsure "{ca}"', mock_funcs=ROOT_MOCKS)
        assert_success(result)
        assert (ca / "root-ca.pem").read_bytes() == before

    def test_a_certificate_without_its_key_is_valid(self, tmp_path):
        ca = tmp_path / "ca"
        run_bash_function([LIB], f'common_caEnsure "{ca}"', mock_funcs=ROOT_MOCKS)
        (ca / "root-ca.key").chmod(0o600)
        (ca / "root-ca.key").unlink()
        assert_success(run_bash_function([LIB], f'common_caValidate "{ca}"', mock_funcs=ROOT_MOCKS))

    def test_a_key_without_its_certificate_fails(self, tmp_path):
        ca = tmp_path / "ca"
        run_bash_function([LIB], f'common_caEnsure "{ca}"', mock_funcs=ROOT_MOCKS)
        (ca / "root-ca.pem").chmod(0o600)
        (ca / "root-ca.pem").unlink()
        result = run_bash_function([LIB], f'common_caEnsure "{ca}"', mock_funcs=ROOT_MOCKS)
        assert_failure(result)
        assert "without root-ca.pem" in result.stderr

    def test_a_key_of_another_ca_fails(self, tmp_path):
        first, second = tmp_path / "first", tmp_path / "second"
        run_bash_function([LIB], f'common_caEnsure "{first}"; common_caEnsure "{second}"', mock_funcs=ROOT_MOCKS)
        (first / "root-ca.key").chmod(0o600)
        (first / "root-ca.key").write_bytes((second / "root-ca.key").read_bytes())
        result = run_bash_function([LIB], f'common_caValidate "{first}"', mock_funcs=ROOT_MOCKS)
        assert_failure(result)
        assert "does not match" in result.stderr


def run_ca(call: str, *not_root) -> subprocess.CompletedProcess:
    return run_bash_function([LIB], call, mock_funcs=OWNER_MOCKS,
                             env_vars={"NOT_ROOT": " ".join(str(path) for path in not_root)})


def make_ca(ca):
    assert_success(run_bash_function([LIB], f'common_caEnsure "{ca}"', mock_funcs=ROOT_MOCKS))


class TestCaOwnership:
    """Only root may be able to change the CA directory, root-ca.pem and root-ca.key, and
    only root may read root-ca.key. Another user who creates wazuh-ca first must not
    choose the CA that signs the certificates."""

    def test_accepts_the_modes_of_a_new_ca(self, tmp_path):
        ca = tmp_path / "wazuh-ca"
        make_ca(ca)
        assert_success(run_ca(f'common_caValidate "{ca}"'))

    def test_accepts_the_modes_of_the_indexer_package(self, tmp_path):
        # /etc/wazuh-indexer/ca is root:wazuh-indexer 0750, root-ca.pem 0640, root-ca.key 0400.
        ca = tmp_path / "ca"
        make_ca(ca)
        ca.chmod(0o750)
        (ca / "root-ca.pem").chmod(0o640)
        assert_success(run_ca(f'common_caValidate "{ca}"'))

    @pytest.mark.parametrize("func", ["common_caValidate", "common_caEnsure"])
    def test_refuses_a_ca_directory_of_another_user(self, tmp_path, func):
        ca = tmp_path / "wazuh-ca"
        make_ca(ca)
        result = run_ca(f'{func} "{ca}"', ca)
        assert_failure(result)
        assert NOT_OWNED_MESSAGE in result.stderr

    @pytest.mark.parametrize("mode", [0o770, 0o707, 0o1777], ids=oct)
    def test_refuses_a_ca_directory_group_or_others_can_write(self, tmp_path, mode):
        ca = tmp_path / "wazuh-ca"
        make_ca(ca)
        ca.chmod(mode)
        result = run_ca(f'common_caEnsure "{ca}"')
        assert_failure(result)
        assert WRITABLE_MESSAGE in result.stderr
        # The directory is root's: changing its owner is not the advice.
        assert "changing its owner" not in result.stderr

    def test_refuses_a_key_of_another_user(self, tmp_path):
        ca = tmp_path / "wazuh-ca"
        make_ca(ca)
        result = run_ca(f'common_caValidate "{ca}"', ca / "root-ca.key")
        assert_failure(result)
        assert "root-ca.key must be a regular file owned by root and not readable or writable by group or others" in result.stderr

    @pytest.mark.parametrize("mode", [0o440, 0o404, 0o620, 0o602], ids=oct)
    def test_refuses_a_key_group_or_others_can_read_or_write(self, tmp_path, mode):
        ca = tmp_path / "wazuh-ca"
        make_ca(ca)
        (ca / "root-ca.key").chmod(mode)
        result = run_ca(f'common_caValidate "{ca}"')
        assert_failure(result)
        assert "not readable or writable by group or others" in result.stderr

    def test_refuses_a_key_that_is_a_link(self, tmp_path):
        ca = tmp_path / "wazuh-ca"
        make_ca(ca)
        key = ca / "root-ca.key"
        target = tmp_path / "elsewhere.key"
        target.write_bytes(key.read_bytes())
        target.chmod(0o400)
        key.chmod(0o600)
        key.unlink()
        key.symlink_to(target)
        result = run_ca(f'common_caEnsure "{ca}"')
        assert_failure(result)
        assert "root-ca.key must be a regular file" in result.stderr

    def test_refuses_a_certificate_of_another_user(self, tmp_path):
        ca = tmp_path / "wazuh-ca"
        make_ca(ca)
        result = run_ca(f'common_caValidate "{ca}"', ca / "root-ca.pem")
        assert_failure(result)
        assert "root-ca.pem must be a regular file owned by root and not writable by group or others" in result.stderr

    @pytest.mark.parametrize("mode", [0o664, 0o646], ids=oct)
    def test_refuses_a_certificate_group_or_others_can_write(self, tmp_path, mode):
        ca = tmp_path / "wazuh-ca"
        make_ca(ca)
        (ca / "root-ca.pem").chmod(mode)
        result = run_ca(f'common_caValidate "{ca}"')
        assert_failure(result)
        assert "root-ca.pem must be a regular file" in result.stderr

    def test_refuses_a_certificate_that_is_a_link(self, tmp_path):
        ca = tmp_path / "wazuh-ca"
        make_ca(ca)
        pem = ca / "root-ca.pem"
        target = tmp_path / "elsewhere.pem"
        target.write_bytes(pem.read_bytes())
        pem.unlink()
        pem.symlink_to(target)
        result = run_ca(f'common_caEnsure "{ca}"')
        assert_failure(result)
        assert "root-ca.pem must be a regular file" in result.stderr

    def test_ensure_refuses_a_directory_of_another_user_without_a_ca(self, tmp_path):
        # The directory was changed to root before, and a credentials.env of the other
        # user stayed in it.
        ca = tmp_path / "wazuh-ca"
        ca.mkdir()
        env = ca / "credentials.env"
        env.write_text("WAZUH_MANAGER_API_PASSWORD=Planted.Pass1\n")
        result = run_ca(f'common_caEnsure "{ca}"', ca)
        assert_failure(result)
        assert NOT_OWNED_MESSAGE in result.stderr
        assert not (ca / "root-ca.pem").exists()
        assert not (ca / "root-ca.key").exists()
        assert env.read_text() == "WAZUH_MANAGER_API_PASSWORD=Planted.Pass1\n"

    def test_ensure_refuses_a_directory_others_can_write_without_a_ca(self, tmp_path):
        ca = tmp_path / "wazuh-ca"
        ca.mkdir()
        ca.chmod(0o777)
        result = run_ca(f'common_caEnsure "{ca}"')
        assert_failure(result)
        assert WRITABLE_MESSAGE in result.stderr
        assert not (ca / "root-ca.pem").exists()

    def test_ensure_refuses_a_directory_another_user_creates_in_the_meantime(self, tmp_path):
        # The directory does not exist when common_caEnsure starts. The other user
        # creates it, with a credentials.env, right before mkdir -p, which then succeeds.
        ca = tmp_path / "wazuh-ca"
        calls = tmp_path / "chown_calls"
        mocks = {
            **OWNER_MOCKS,
            "chown": f'echo "$*" >> "{calls}"',
            "mkdir": f'command mkdir -m 755 "{ca}"; echo planted > "{ca}/credentials.env"; command mkdir "$@"',
        }
        result = run_bash_function([LIB], f'common_caEnsure "{ca}"', mock_funcs=mocks, env_vars={"NOT_ROOT": str(ca)})
        assert_failure(result)
        assert NOT_OWNED_MESSAGE in result.stderr
        assert not calls.exists()
        assert oct(ca.stat().st_mode & 0o777) == "0o755"
        assert sorted(path.name for path in ca.iterdir()) == ["credentials.env"]

    def test_ensure_creates_the_ca_in_an_empty_directory_of_root(self, tmp_path):
        ca = tmp_path / "wazuh-ca"
        ca.mkdir()
        ca.chmod(0o755)
        result = run_ca(f'common_caEnsure "{ca}" && common_caValidate "{ca}"')
        assert_success(result)
        assert oct(ca.stat().st_mode & 0o777) == "0o700"
        assert (ca / "root-ca.key").exists()
