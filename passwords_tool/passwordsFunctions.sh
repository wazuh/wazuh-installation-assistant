# Passwords tool - library functions
# Copyright (C) Wazuh Inc.
#
# This program is a free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

function passwords_changePassword() {

    if [ -n "${changeall}" ]; then
        if [ -n "${indexer_installed}" ]; then
            eval "mkdir /etc/wazuh-indexer/backup/ ${debug}"
            eval "cp ${security_conf}/* /etc/wazuh-indexer/backup/ ${debug}"
            passwords_createBackUp
        fi

        for i in "${!passwords[@]}"; do
            if [ -n "${indexer_installed}" ] && [ -f "/etc/wazuh-indexer/backup/internal_users.yml" ]; then
                passwords_replaceHash "${users[i]}" "${hashes[i]}"
            fi

            if [ "${users[i]}" == "wazuh-manager" ]; then
                managerpass=${passwords[i]}
            elif [ "${users[i]}" == "kibanaserver" ]; then
                dashpass=${passwords[i]}
            fi
        done
    else
        if [ -z "${api}" ] && [ -n "${indexer_installed}" ]; then
            eval "mkdir /etc/wazuh-indexer/backup/ ${debug}"
            eval "cp ${security_conf}/* /etc/wazuh-indexer/backup/ ${debug}"
            passwords_createBackUp
        fi

        if [ -n "${indexer_installed}" ] && [ -f "/etc/wazuh-indexer/backup/internal_users.yml" ]; then
            passwords_replaceHash "${nuser}" "${hash}"
        fi

        if [ "${nuser}" == "wazuh-manager" ]; then
            managerpass=${password}
        elif [ "${nuser}" == "kibanaserver" ]; then
            dashpass=${password}
        fi
    fi

}

# Writes the new passwords of wazuh-manager and kibanaserver to the keystores of this
# host. It runs once the Wazuh indexer uses the new passwords and they are saved, so a
# failed write only leaves a keystore to update by hand. Both keystores are tried.
function passwords_updateKeystores() {

    local keystore_failed=""

    if [ "${nuser}" == "wazuh-manager" ] || [ -n "${changeall}" ]; then
        if [ -n "${wazuh_installed}" ]; then
            if [ -n "${managerpass}" ]; then
                if passwords_updateManagerKeystore "${managerpass}"; then
                    manager_keystore_updated=1
                    restart_manager=1
                    common_logger -w "If this is a multi-node deployment, update the keystore of every other Wazuh manager node and restart them."
                else
                    common_logger -e "The Wazuh indexer already uses the new password of user wazuh-manager, but the Wazuh manager keystore still holds the previous one. Write the new password (WAZUH_INDEXER_MANAGER_PASSWORD in ${indexer_config_path}/export/credentials.env, or the one you set with -p) with: echo 'wazuh-manager' | ${manager_keystore} -f indexer -k username; echo '<WAZUH_INDEXER_MANAGER_PASSWORD>' | ${manager_keystore} -f indexer -k password. Then restart the Wazuh manager."
                    keystore_failed=1
                fi
            else
                common_logger -w "Skipping Wazuh manager keystore update: no password available for the wazuh-manager user."
            fi
        elif [ -n "${managerpass}" ]; then
            common_logger -w "The Wazuh manager is not installed on this host. Update the indexer password in the keystore of every Wazuh manager node and restart them."
        fi
    fi

    if [ "${nuser}" == "kibanaserver" ] || [ -n "${changeall}" ]; then
        if [ -n "${dashboard_installed}" ] && [ -n "${dashpass}" ]; then
            if passwords_updateDashboardKeystore "opensearch.password" "${dashpass}"; then
                dashboard_keystore_updated=1
                restart_dashboard=1
                common_logger -w "If this is a multi-node deployment, update opensearch.password in the keystore of every other Wazuh dashboard node and restart them."
            else
                common_logger -e "The Wazuh indexer already uses the new password of user kibanaserver, but the Wazuh dashboard keystore still holds the previous one. Write the new password (WAZUH_INDEXER_KIBANASERVER_PASSWORD in ${indexer_config_path}/export/credentials.env, or the one you set with -p) with: echo '<WAZUH_INDEXER_KIBANASERVER_PASSWORD>' | OSD_PATH_CONF=${dashboard_config_path} ${dashboard_keystore} --allow-root add opensearch.password --stdin --force. Then restart the Wazuh dashboard."
                keystore_failed=1
            fi
        elif [ -n "${dashpass}" ]; then
            common_logger -w "The Wazuh dashboard is not installed on this host. Update opensearch.password in the keystore of every Wazuh dashboard node and restart them."
        fi
    fi

    if [ -n "${keystore_failed}" ]; then
        return 1
    fi

}

function passwords_changePasswordApi() {

    if [ -n "${changeall}" ]; then
        for i in "${!api_users[@]}"; do
            if ! passwords_changeApiUserPassword "${api_users[i]}" "${api_passwords[i]}" 1; then
                return 1
            fi
        done
    else
        if ! passwords_changeApiUserPassword "${nuser}" "${password}" "${autopass}"; then
            return 1
        fi
    fi

}

function passwords_changeApiUserPassword() {

    local user="${1}"
    local new_password="${2}"
    local generated="${3}"
    local rbac_output
    local rbac_status

    if [ ! -x "${rbac_control}" ]; then
        common_logger -e "Cannot find ${rbac_control}. The password of the Wazuh API user ${user} was not changed."
        return 1
    fi

    # rbac_control reads the new password from the standard input and never prints it.
    rbac_output=$(printf '%s\n' "${new_password}" | "${rbac_control}" change-password -u "${user}" -p - 2>&1)
    rbac_status=$?
    if [ "${rbac_status}" -ne 0 ] || ! grep -Eq "^[[:space:]]*${user}: UPDATED$" <<< "${rbac_output}"; then
        common_logger -e "The password of the Wazuh API user ${user} could not be changed: $(echo "${rbac_output}" | tr -s '\n\t' '  ')"
        return 1
    fi
    common_logger "The password of the Wazuh API user ${user} was changed."

    passwords_saveCredential "${user}" "${new_password}" "${generated}"

    if [ "${user}" == "wazuh-internal-client" ]; then
        if [ -n "${dashboard_installed}" ]; then
            if ! passwords_updateDashboardKeystore "wazuh_core.hosts.default.password" "${new_password}"; then
                return 1
            fi
            dashboard_keystore_updated=1
            restart_dashboard=1
            common_logger -w "If this is a multi-node deployment, update wazuh_core.hosts.default.password in the keystore of every other Wazuh dashboard node and restart them."
        else
            common_logger -w "The Wazuh dashboard is not installed on this host. Update wazuh_core.hosts.default.password in the keystore of every Wazuh dashboard node and restart them."
        fi
    fi

}

# Checks that the user is supported and that its component is on this host. It needs
# no password, so it runs before the password is asked.
function passwords_checkUser() {

    if passwords_isInList "${nuser}" "${api_accounts[@]}"; then
        if [ -z "${wazuh_installed}" ]; then
            common_logger -e "The Wazuh manager is not installed on this host, so the password of the Wazuh API user ${nuser} cannot be changed here."
            exit 1;
        fi
        api=1
        return 0
    fi

    if passwords_isInList "${nuser}" "${indexer_accounts[@]}"; then
        if [ -z "${indexer_installed}" ]; then
            common_logger -e "The Wazuh indexer is not installed on this host, so the password of the Wazuh indexer user ${nuser} cannot be changed here."
            exit 1;
        fi
        return 0
    fi

    common_logger -e "The user ${nuser} is not supported. Supported users: ${indexer_accounts[*]} ${api_accounts[*]}."
    exit 1;

}

# Checks that a Wazuh indexer user is in the internal users that passwords_readUsers read.
function passwords_checkIndexerUser() {

    if ! passwords_isInList "${nuser}" "${users[@]}"; then
        common_logger -e "The user ${nuser} does not exist in the internal users of the Wazuh indexer."
        exit 1;
    fi

}

# Checks the local.env and export/credentials.env files of this host before any
# password is changed: a file that cannot be used is reported first.
function passwords_checkCredentialsFile() {

    local file env_status

    for file in "${indexer_config_path}/local.env" "${indexer_config_path}/export/credentials.env" \
        "${manager_config_path}/local.env" "${manager_config_path}/export/credentials.env" \
        "${dashboard_config_path}/local.env" $(passwords_getDeploymentFile); do
        env_status=0
        common_envGet "${file}" WAZUH_INDEXER_ADMIN_PASSWORD > /dev/null || env_status=$?
        if [ "${env_status}" -eq 2 ]; then
            common_logger -e "The credentials file ${file} cannot be used, so no password was changed. Fix the problem shown above and run the tool again."
            exit 1;
        fi
    done

}

function passwords_checkPassword() {

    local validation_error

    # Same rule as the Wazuh packages.
    if ! validation_error=$(common_passwordValidate "${1}" 2>&1); then
        common_logger -e "Invalid password: ${validation_error}."
        exit 1
    fi

}

function passwords_createBackUp() {

    if [ -z "${indexer_installed}" ] && [ -z "${dashboard_installed}" ]; then
        common_logger -e "Cannot find Wazuh indexer or Wazuh dashboard on the system."
        passwords_removeBackUp
        exit 1;
    else
        if [ -n "${indexer_installed}" ]; then
            capem=$(grep "plugins.security.ssl.transport.pemtrustedcas_filepath: " /etc/wazuh-indexer/opensearch.yml )
            rcapem="plugins.security.ssl.transport.pemtrustedcas_filepath: "
            capem="${capem//$rcapem}"
        fi
    fi

    common_logger -d "Creating passwords backup."
    if [ ! -d "/etc/wazuh-indexer/backup" ]; then
        eval "mkdir /etc/wazuh-indexer/backup ${debug}"
    fi
    securityadmin_attempt=1
    while true; do
        eval "JAVA_HOME=/usr/share/wazuh-indexer/jdk/ OPENSEARCH_CONF_DIR=/etc/wazuh-indexer ${security_tools}/securityadmin.sh -backup /etc/wazuh-indexer/backup -icl -p 9200 -nhnv -cacert ${capem} -cert ${adminpem} -key ${adminkey} -h ${IP} ${debug}; e_code=\${PIPESTATUS[0]}"
        if [ "${e_code}" == 0 ] || [ "${securityadmin_attempt}" -ge "${securityadmin_attempts}" ]; then
            break
        fi
        common_logger -w "The backup could not be created. Retrying in ${securityadmin_retry_delay} seconds (${securityadmin_attempt}/${securityadmin_attempts})."
        securityadmin_attempt=$((securityadmin_attempt+1))
        sleep "${securityadmin_retry_delay}"
    done
    if [ "${e_code}" != 0 ]; then
        common_logger -e "The backup could not be created"
        passwords_removeBackUp
        if [[ $(type -t installCommon_rollBack) == "function" ]]; then
            installCommon_rollBack
        fi
        exit 1;
    fi
    common_logger -d "Passwords backup created in /etc/wazuh-indexer/backup."

}

# A root-owned backup directory left behind stops the Wazuh indexer from starting.
function passwords_removeBackUp() {

    eval "rm -rf /etc/wazuh-indexer/backup/ ${debug}"

}

function passwords_generateHash() {

    if [ -n "${changeall}" ]; then
        common_logger -d "Generating password hashes."
        hashes=()
        for i in "${!passwords[@]}"; do
            nhash=$(passwords_hashPassword "${passwords[i]}")
            if [ -z "${nhash}" ]; then
                common_logger -e "Hash generation failed."
                if [[ $(type -t installCommon_rollBack) == "function" ]]; then
                    installCommon_rollBack
                fi
                exit 1;
            fi
            hashes+=("${nhash}")
        done
        common_logger -d "Password hashes generated."
    else
        common_logger "Generating password hash"
        hash=$(passwords_hashPassword "${password}")
        if [ -z "${hash}" ]; then
            common_logger -e "Hash generation failed."
            if [[ $(type -t installCommon_rollBack) == "function" ]]; then
                installCommon_rollBack
            fi
            exit 1;
        fi
        common_logger -d "Password hash generated."
    fi

}

function passwords_generatePassword() {

    common_logger -d "Generating random password."
    if ! password=$(common_passwordGenerate); then
        common_logger -e "The password could not been generated."
        exit 1;
    fi

}

function passwords_generatePasswords() {

    common_logger -d "Generating random passwords."
    passwords=()
    api_passwords=()

    for i in "${!users[@]}"; do
        passwords_generatePassword
        passwords+=("${password}")
    done

    for i in "${!api_users[@]}"; do
        passwords_generatePassword
        api_passwords+=("${password}")
    done

    password=""

}

# Prints the local.env key of a user, the same key the Wazuh packages use.
function passwords_getEnvKey() {

    case "${1}" in
        "admin") echo "WAZUH_INDEXER_ADMIN_PASSWORD" ;;
        "kibanaserver") echo "WAZUH_INDEXER_KIBANASERVER_PASSWORD" ;;
        "wazuh-manager") echo "WAZUH_INDEXER_MANAGER_PASSWORD" ;;
        "wazuh") echo "WAZUH_MANAGER_API_PASSWORD" ;;
        "wazuh-internal-client") echo "WAZUH_MANAGER_WUI_PASSWORD" ;;
        *) return 1 ;;
    esac

}

function passwords_getNetworkHost() {

    IP=$(grep -hr "^network.host:" /etc/wazuh-indexer/opensearch.yml)
    NH="network.host: "
    IP="${IP//$NH}"

    # Remove surrounding double quotes if present
    IP="${IP//\"}"

    #allow to find ip with an interface
    if [[ ${IP} =~ _.*_ ]]; then
        interface="${IP//_}"
        IP=$(ip -o -4 addr list "${interface}" | awk '{print $4}' | cut -d/ -f1)
    fi

    if [ "${IP}" == "0.0.0.0" ]; then
        IP="localhost"
    fi
}

# Prints the bcrypt hash of a password. The password reaches hash.sh through its
# environment, never through the command line.
function passwords_hashPassword() {

    WAZUH_PASSWORDS_TOOL_SECRET="${1}" OPENSEARCH_JAVA_HOME="/usr/share/wazuh-indexer/jdk" bash "${hash_tool}" -env WAZUH_PASSWORDS_TOOL_SECRET 2>/dev/null | grep -Eo '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$' | tail -n 1

}

function passwords_isInList() {

    local item="${1}"
    local element
    shift

    for element in "$@"; do
        if [ "${element}" == "${item}" ]; then
            return 0
        fi
    done
    return 1

}

function passwords_readUsers() {

    passwords_updateInternalUsers
    users=()
    for account in "${indexer_accounts[@]}"; do
        if grep -q "^${account}:$" ${security_conf}/internal_users.yml; then
            users+=("${account}")
        fi
    done

}

function passwords_isServiceActive() {

    if [ "$#" -ne 1 ]; then
        common_logger -e "passwords_isServiceActive must be called with 1 argument."
        return 1
    fi

    local service_name="${1}"

    # wazuh-manager is Type=forking with RemainAfterExit=yes and no PIDFile,
    # so systemd (and the equivalent SysV init status action) only require
    # *some* forked process from the unit's cgroup to still be alive to keep
    # reporting it as active/running -- e.g. wazuh-manager-apid on its own,
    # even if the core daemons (analysisd, remoted, etc.) already crashed.
    # Checking wazuh-manager-control status reflects each daemon's real
    # state instead.
    if [ "${service_name}" == "wazuh-manager" ] && [ -x /var/wazuh-manager/bin/wazuh-manager-control ]; then
        # Daemons enabled by default on every install, per the DAEMONS list
        # in wazuh/wazuh's src/init/wazuh-server.sh on 5.0.1. wazuh-manager-
        # clusterd and wazuh-manager-authd are optional/configurable, so they
        # are intentionally left out of this check. Unlike 4.x, execd,
        # syscheckd, logcollector and monitord are not separate daemons in
        # 5.0.1, so they are not in that DAEMONS list.
        manager_core_daemons=(wazuh-manager-db wazuh-manager-analysisd wazuh-manager-remoted wazuh-manager-modulesd wazuh-manager-apid)
        manager_status=$(/var/wazuh-manager/bin/wazuh-manager-control status 2>/dev/null)
        for manager_daemon in "${manager_core_daemons[@]}"; do
            if ! echo "${manager_status}" | grep -q "^${manager_daemon} is running"; then
                return 1
            fi
        done
        return 0
    fi

    if [[ -d /run/systemd/system ]]; then
        # Check if service is active using systemctl
        if systemctl is-active --quiet "${service_name}.service" 2>/dev/null; then
            return 0
        else
            return 1
        fi
    elif ps -p 1 -o comm= | grep "init"; then
        # Check service status for init systems
        if /etc/init.d/"${service_name}" status >/dev/null 2>&1; then
            return 0
        else
            return 1
        fi
    elif [ -x "/etc/rc.d/init.d/${service_name}" ]; then
        # Check service status for rc.d systems
        if /etc/rc.d/init.d/"${service_name}" status >/dev/null 2>&1; then
            return 0
        else
            return 1
        fi
    else
        common_logger -w "Cannot determine service status. No service manager found on the system."
        return 1
    fi

}

# Reads the new password from the standard input, so it never shows up in the process list.
function passwords_readPassword() {

    local password_confirmation

    if [ -t 0 ]; then
        echo "The password must have between 12 and 64 characters, only these characters: A-Z a-z 0-9 . , _ + : @ % ^ = ~ -, and at least one upper case letter, one lower case letter, one digit and one symbol." >&2
        IFS= read -r -s -p "New password for user ${nuser}: " password
        echo >&2
        IFS= read -r -s -p "Repeat the new password: " password_confirmation
        echo >&2
        if [ "${password}" != "${password_confirmation}" ]; then
            common_logger -e "The passwords do not match."
            exit 1;
        fi
    else
        IFS= read -r password
    fi

    if [ -z "${password}" ]; then
        common_logger -e "No password was given on the standard input."
        exit 1;
    fi

}

# Writes the hash of a user in the internal_users.yml backup. The hash reaches awk
# through its environment.
function passwords_replaceHash() {

    WAZUH_PASSWORDS_TOOL_HASH="${2}" awk -v user="${1}:" 'prev==user{sub(/\042.*/,""); $0=$0 "\"" ENVIRON["WAZUH_PASSWORDS_TOOL_HASH"] "\""} {prev=$1} 1' /etc/wazuh-indexer/backup/internal_users.yml > internal_users.yml_tmp && mv -f internal_users.yml_tmp /etc/wazuh-indexer/backup/internal_users.yml

}

function passwords_restartPendingServices() {

    if [ -n "${restart_manager}" ]; then
        if passwords_isServiceActive "wazuh-manager"; then
            passwords_restartService "wazuh-manager"
        elif [ -n "${manager_keystore_updated}" ]; then
            common_logger -w "The Wazuh manager keystore was updated, but the wazuh-manager service is not running. The restart is pending: the new Wazuh indexer credentials will be applied when the service starts."
        else
            common_logger -w "wazuh-manager service is not running. Skipping restart."
        fi
    fi

    if [ -n "${restart_dashboard}" ]; then
        if passwords_isServiceActive "wazuh-dashboard"; then
            passwords_restartService "wazuh-dashboard"
        elif [ -n "${dashboard_keystore_updated}" ]; then
            common_logger -w "The Wazuh dashboard keystore was updated, but the wazuh-dashboard service is not running. The restart is pending: the new credentials will be applied when the service starts."
        else
            common_logger -w "wazuh-dashboard service is not running. Skipping restart."
        fi
    fi

}

function passwords_restartService() {

    common_logger -d "Restarting ${1} service..."
    if [ "$#" -ne 1 ]; then
        common_logger -e "passwords_restartService must be called with 1 argument."
        exit 1
    fi

    if [[ -d /run/systemd/system ]]; then
        eval "systemctl daemon-reload ${debug}"
        eval "systemctl restart ${1}.service ${debug}; e_code=\${PIPESTATUS[0]}"
        if [  "${e_code}" != 0  ]; then
            common_logger -e "${1} could not be started."
            if [ -n "$(command -v journalctl)" ]; then
                eval "journalctl -u ${1} >> ${logfile}"
            fi
            if [[ $(type -t installCommon_rollBack) == "function" ]]; then
                installCommon_rollBack
            fi
            exit 1;
        else
            # systemctl restart can return success immediately even if the
            # service later fails to initialize (e.g. under resource
            # pressure). Poll is-active for a short window to catch that
            # before moving on, instead of only checking the restart call
            # itself.
            restart_check_retries=12
            restart_check_delay=5
            restart_check_attempt=0
            service_is_active=""

            while [ "${restart_check_attempt}" -lt "${restart_check_retries}" ]; do
                if passwords_isServiceActive "${1}"; then
                    service_is_active="true"
                    break
                fi
                restart_check_attempt=$((restart_check_attempt+1))
                sleep "${restart_check_delay}"
            done

            if [ -z "${service_is_active}" ]; then
                common_logger -e "${1} restarted but did not stay active (checked for $((restart_check_retries * restart_check_delay))s). It may have failed to initialize, for example due to insufficient resources."
                if [ -n "$(command -v journalctl)" ]; then
                    eval "journalctl -u ${1} >> ${logfile}"
                fi
                if [[ $(type -t installCommon_rollBack) == "function" ]]; then
                    installCommon_rollBack
                fi
                exit 1;
            else
                common_logger -d "${1} started."
            fi
        fi
    elif ps -p 1 -o comm= | grep "init"; then
        eval "/etc/init.d/${1} restart ${debug}; e_code=\${PIPESTATUS[0]}"
        if [  "${e_code}" != 0  ]; then
            common_logger -e "${1} could not be started."
            if [ -n "$(command -v journalctl)" ]; then
                eval "journalctl -u ${1} >> ${logfile}"
            fi
            if [[ $(type -t installCommon_rollBack) == "function" ]]; then
                installCommon_rollBack
            fi
            exit 1;
        else
            # Same rationale as the systemd branch above: the restart command
            # can return success immediately even if the service later fails
            # to initialize. Poll the init script's own status action for a
            # short window before considering the restart actually successful.
            restart_check_retries=12
            restart_check_delay=5
            restart_check_attempt=0
            service_is_active=""

            while [ "${restart_check_attempt}" -lt "${restart_check_retries}" ]; do
                if passwords_isServiceActive "${1}"; then
                    service_is_active="true"
                    break
                fi
                restart_check_attempt=$((restart_check_attempt+1))
                sleep "${restart_check_delay}"
            done

            if [ -z "${service_is_active}" ]; then
                common_logger -e "${1} restarted but did not stay active (checked for $((restart_check_retries * restart_check_delay))s). It may have failed to initialize, for example due to insufficient resources."
                if [ -n "$(command -v journalctl)" ]; then
                    eval "journalctl -u ${1} >> ${logfile}"
                fi
                if [[ $(type -t installCommon_rollBack) == "function" ]]; then
                    installCommon_rollBack
                fi
                exit 1;
            else
                common_logger -d "${1} started."
            fi
        fi
    elif [ -x "/etc/rc.d/init.d/${1}" ] ; then
        eval "/etc/rc.d/init.d/${1} restart ${debug}; e_code=\${PIPESTATUS[0]}"
        if [  "${e_code}" != 0  ]; then
            common_logger -e "${1} could not be started."
            if [ -n "$(command -v journalctl)" ]; then
                eval "journalctl -u ${1} >> ${logfile}"
            fi
            if [[ $(type -t installCommon_rollBack) == "function" ]]; then
                installCommon_rollBack
            fi
            exit 1;
        else
            # Same rationale as the systemd branch above: poll the init
            # script's own status action for a short window before
            # considering the restart actually successful.
            restart_check_retries=12
            restart_check_delay=5
            restart_check_attempt=0
            service_is_active=""

            while [ "${restart_check_attempt}" -lt "${restart_check_retries}" ]; do
                if passwords_isServiceActive "${1}"; then
                    service_is_active="true"
                    break
                fi
                restart_check_attempt=$((restart_check_attempt+1))
                sleep "${restart_check_delay}"
            done

            if [ -z "${service_is_active}" ]; then
                common_logger -e "${1} restarted but did not stay active (checked for $((restart_check_retries * restart_check_delay))s). It may have failed to initialize, for example due to insufficient resources."
                if [ -n "$(command -v journalctl)" ]; then
                    eval "journalctl -u ${1} >> ${logfile}"
                fi
                if [[ $(type -t installCommon_rollBack) == "function" ]]; then
                    installCommon_rollBack
                fi
                exit 1;
            else
                common_logger -d "${1} started."
            fi
        fi
    else
        if [[ $(type -t installCommon_rollBack) == "function" ]]; then
            installCommon_rollBack
        fi
        common_logger -e "${1} could not start. No service manager found on the system."
        exit 1;
    fi

}

function passwords_runSecurityAdmin() {

    common_logger -d "Running security admin tool."
    if [ -z "${indexer_installed}" ] && [ -z "${dashboard_installed}" ]; then
        common_logger -e "Cannot find Wazuh indexer or Wazuh dashboard on the system."
        passwords_removeBackUp
        exit 1;
    else
        if [ -n "${indexer_installed}" ]; then
            capem=$(grep "plugins.security.ssl.transport.pemtrustedcas_filepath: " /etc/wazuh-indexer/opensearch.yml )
            rcapem="plugins.security.ssl.transport.pemtrustedcas_filepath: "
            capem="${capem//$rcapem}"
        fi
    fi

    common_logger -d "Loading new passwords changes."
    securityadmin_attempt=1
    while true; do
        eval "OPENSEARCH_CONF_DIR=/etc/wazuh-indexer ${security_tools}/securityadmin.sh -f /etc/wazuh-indexer/backup/internal_users.yml -t internalusers -p 9200 -nhnv -cacert ${capem} -cert ${adminpem} -key ${adminkey} -icl -h ${IP} ${debug}; e_code=\${PIPESTATUS[0]}"
        if [ "${e_code}" == 0 ] || [ "${securityadmin_attempt}" -ge "${securityadmin_attempts}" ]; then
            break
        fi
        common_logger -w "Could not load the changes. Retrying in ${securityadmin_retry_delay} seconds (${securityadmin_attempt}/${securityadmin_attempts})."
        securityadmin_attempt=$((securityadmin_attempt+1))
        sleep "${securityadmin_retry_delay}"
    done
    if [  "${e_code}" != 0  ]; then
        common_logger -e "Could not load the changes."
        passwords_removeBackUp
        exit 1;
    fi
    cp /etc/wazuh-indexer/backup/internal_users.yml ${security_conf}/internal_users.yml
    passwords_removeBackUp

    if [[ -n "${nuser}" ]]; then
        common_logger "The password of the Wazuh indexer user ${nuser} was changed."
    fi

    if [ -n "${changeall}" ]; then
        common_logger "The passwords of the Wazuh indexer users were changed."
    fi

}

# Prints the files of this host that hold the key of a user: the export/credentials.env
# of the package that owns the user and the local.env of every package that uses it.
function passwords_getCredentialFiles() {

    case "${1}" in
        "WAZUH_INDEXER_ADMIN_PASSWORD")
            echo "${indexer_config_path}/export/credentials.env ${indexer_config_path}/local.env" ;;
        "WAZUH_INDEXER_KIBANASERVER_PASSWORD")
            echo "${indexer_config_path}/export/credentials.env ${indexer_config_path}/local.env ${dashboard_config_path}/local.env" ;;
        "WAZUH_INDEXER_MANAGER_PASSWORD")
            echo "${indexer_config_path}/export/credentials.env ${indexer_config_path}/local.env ${manager_config_path}/local.env" ;;
        "WAZUH_MANAGER_API_PASSWORD")
            echo "${manager_config_path}/export/credentials.env ${manager_config_path}/local.env" ;;
        "WAZUH_MANAGER_WUI_PASSWORD")
            echo "${manager_config_path}/export/credentials.env ${manager_config_path}/local.env ${dashboard_config_path}/local.env" ;;
    esac

}

# Prints the credentials.env that -g keeps next to the root CA (wazuh-ca next to the
# tool, or WAZUH_CA_DIR), so a later -g gives the new passwords to the new nodes.
function passwords_getDeploymentFile() {

    local ca_dir

    if ca_dir=$(common_caGetDir 2>/dev/null); then
        echo "${ca_dir}/credentials.env"
    fi

}

# Prints the local.env of the package that owns a key. The tool creates it when no
# credential file of this host holds the key, so a new password is never lost.
function passwords_getOwnerFile() {

    case "${1}" in
        WAZUH_INDEXER_*) echo "${indexer_config_path}/local.env" ;;
        WAZUH_MANAGER_*) echo "${manager_config_path}/local.env" ;;
        *) return 1 ;;
    esac

}

# Checks, before any password is changed, that the configuration directory of the
# package that owns each user exists, so a new password always has a file to go to.
function passwords_checkOwnerDirs() {

    local user key dir
    local -a to_change=("${users[@]}" "${api_users[@]}")

    if [ -n "${nuser}" ]; then
        to_change=("${nuser}")
    fi

    for user in "${to_change[@]}"; do
        key=$(passwords_getEnvKey "${user}") || continue
        dir=$(dirname "$(passwords_getOwnerFile "${key}")")
        if [ ! -d "${dir}" ]; then
            common_logger -e "${dir} does not exist, so the new password of user ${user} could not be saved. No password was changed."
            exit 1;
        fi
    done

}

# Records a new password in the credential files of this host that already hold the
# key, so they never keep an old one. When none of them holds it, the local.env of
# the package that owns the user is created with it.
function passwords_saveCredential() {

    local user="${1}"
    local new_password="${2}"
    local generated="${3}"
    local key file deployment_file deployment_saved=""
    local -a saved=()

    if ! key=$(passwords_getEnvKey "${user}"); then
        return 0
    fi

    deployment_file=$(passwords_getDeploymentFile)
    for file in $(passwords_getCredentialFiles "${key}") ${deployment_file}; do
        common_envGet "${file}" "${key}" > /dev/null 2>&1 || continue
        if ! common_envSet "${file}" "${key}" "${new_password}"; then
            common_logger -e "The new password of user ${user} was applied, but it could not be saved in ${file}. Run the tool again for this user with -p to set a password you know."
            save_failed=1
            return 1
        fi
        saved+=("${file}")
        [ "${file}" == "${deployment_file}" ] && deployment_saved=1
    done
    if [ -z "${deployment_saved}" ]; then
        deployment_skipped_keys+=("${key}")
    fi

    if [ "${#saved[@]}" -eq 0 ]; then
        file=$(passwords_getOwnerFile "${key}")
        if ! common_envSet "${file}" "${key}" "${new_password}"; then
            common_logger -e "The new password of user ${user} was applied, but ${file} could not be created to save it. Run the tool again for this user with -p to set a password you know."
            save_failed=1
            return 1
        fi
        saved+=("${file} (created)")
    fi

    if [ -n "${generated}" ]; then
        common_logger "The new password of user ${user} was saved as ${key} in: ${saved[*]}."
    else
        common_logger "${key} was updated in: ${saved[*]}."
    fi

}

# Says when the copy of the passwords that -g keeps next to the root CA was not updated:
# it is often on another host, and nodes added later take their passwords from it.
# Nothing is said when this host made its own root CA (all-in-one or step-by-step
# installation), because -g was not used.
function passwords_reportDeploymentFile() {

    local deployment_file reason

    if [ "${#deployment_skipped_keys[@]}" -eq 0 ] || [ -f "${indexer_config_path}/ca/root-ca.key" ]; then
        return 0
    fi

    deployment_file=$(passwords_getDeploymentFile)
    if [ -z "${deployment_file}" ]; then
        reason="WAZUH_CA_DIR is not an absolute path"
    elif [ -f "${deployment_file}" ]; then
        reason="${deployment_file} does not hold them"
    else
        reason="there is no ${deployment_file} on this host"
    fi

    common_logger "Not updated in wazuh-ca/credentials.env, the copy of the passwords that -g|--generate-config-files keeps next to the root CA: ${deployment_skipped_keys[*]}. The reason: ${reason}."
    common_logger "If this deployment was installed with -g, set the new values in wazuh-ca/credentials.env on the host where -g ran, so nodes added later get them (see Password management in the Wazuh documentation). When wazuh-ca is on this host, run this tool with WAZUH_CA_DIR set to that directory, and it updates that copy too."

}

function passwords_saveIndexerCredentials() {

    if [ -n "${changeall}" ]; then
        for i in "${!users[@]}"; do
            passwords_saveCredential "${users[i]}" "${passwords[i]}" 1
        done
    else
        passwords_saveCredential "${nuser}" "${password}" "${autopass}"
    fi

}

function passwords_updateInternalUsers() {

    common_logger "Updating the internal users."
    backup_datetime=$(date +"%Y%m%d_%H%M%S")
    internal_users_backup_path="/etc/wazuh-indexer/internalusers-backup"
    passwords_getNetworkHost
    passwords_createBackUp

    eval "mkdir -p ${internal_users_backup_path} ${debug}"
    eval "cp /etc/wazuh-indexer/backup/internal_users.yml ${internal_users_backup_path}/internal_users_${backup_datetime}.yml.bkp ${debug}"
    eval "chmod 750 ${internal_users_backup_path} ${debug}"
    eval "chmod 640 ${internal_users_backup_path}/internal_users_${backup_datetime}.yml.bkp"
    eval "chown -R wazuh-indexer:wazuh-indexer ${internal_users_backup_path} ${debug}"
    common_logger "A backup of the internal users has been saved in the /etc/wazuh-indexer/internalusers-backup folder."

    eval "cp /etc/wazuh-indexer/backup/internal_users.yml ${security_conf}/internal_users.yml ${debug}"
    eval "rm -rf /etc/wazuh-indexer/backup/ ${debug}"
    common_logger -d "The internal users have been updated before changing the passwords."

}

# Writes a value in the Wazuh dashboard keystore. The value goes through the standard
# input. The keystore is root:wazuh-dashboard 0640, so it is written as root.
function passwords_updateDashboardKeystore() {

    local keystore_file="${dashboard_config_path}/opensearch_dashboards.keystore"

    if [ "$#" -ne 2 ]; then
        common_logger -e "passwords_updateDashboardKeystore must be called with 2 arguments."
        return 1
    fi

    if [ ! -x "${dashboard_keystore}" ]; then
        common_logger -e "Cannot find ${dashboard_keystore}. ${1} was not written to the Wazuh dashboard keystore."
        return 1
    fi

    if ! printf '%s' "${2}" | (cd / && OSD_PATH_CONF="${dashboard_config_path}" "${dashboard_keystore}" --allow-root add -f --stdin "${1}") > /dev/null 2>&1; then
        common_logger -e "Could not write ${1} to the Wazuh dashboard keystore."
        return 1
    fi
    chown root:"${dashboard_user}" "${keystore_file}" && chmod 640 "${keystore_file}"

}

function passwords_updateManagerKeystore() {

    if [ "$#" -ne 1 ]; then
        common_logger -e "passwords_updateManagerKeystore must be called with 1 argument."
        return 1
    fi

    printf '%s\n' "wazuh-manager" | "${manager_keystore}" -f indexer -k username
    if [  "${PIPESTATUS[1]}" != 0  ]; then
        common_logger -e "Could not write the Wazuh indexer username to the Wazuh manager keystore."
        return 1
    fi

    printf '%s\n' "${1}" | "${manager_keystore}" -f indexer -k password
    if [  "${PIPESTATUS[1]}" != 0  ]; then
        common_logger -e "Could not write the Wazuh indexer password to the Wazuh manager keystore."
        return 1
    fi

}
