# Wazuh installer - manager.sh functions.
# Copyright (C) Wazuh Inc.
#
# This program is a free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

function manager_startCluster() {

    common_logger -d "Starting Wazuh manager cluster."
    for i in "${!manager_node_names[@]}"; do
        if [[ "${manager_node_names[i]}" == "${winame}" ]]; then
            pos="${i}";
        fi
    done

    for i in "${!manager_node_types[@]}"; do
        if [[ "${manager_node_types[i],,}" == "master" ]]; then
            master_address=${manager_node_ips[i]}
        fi
    done

    key=$(tar -axf "${tar_file}" wazuh-install-files/clusterkey -O)
    # Only the master listens on the cluster port. It listens on the address the workers
    # dial, unless that address is not on this host, such as a NAT address.
    bind_address="0.0.0.0"
    if [[ "${manager_node_types[pos],,}" == "master" ]]; then
        if manager_isHostAddress "${master_address}"; then
            bind_address="${master_address}"
        else
            common_logger -w "The address of the master node in config.yml, ${master_address}, is not an address of this host, so the Wazuh manager cluster listens on all IPv4 interfaces (0.0.0.0). Set cluster.bind_addr in ${manager_conf_file} to the address of this node on the network between the Wazuh manager nodes, and restart the Wazuh manager."
        fi
    fi
    common_logger -d "Wazuh manager cluster bind address: ${bind_address}."

    manager_setConf /cluster/name '"wazuh_cluster"'
    manager_setConf /cluster/node_name "\"${winame}\""
    manager_setConf /cluster/node_type "\"${manager_node_types[pos],,}\""
    manager_setConf /cluster/key "\"${key}\""
    manager_setConf /cluster/port 1516
    manager_setConf /cluster/bind_addr "\"${bind_address}\""
    manager_setConf /cluster/nodes "[\"${master_address}\"]"
    manager_setConf /cluster/hidden false

}

# True when the given IP is an address of this host, or the given name resolves to one
# and to no address outside the host. The master binds every address a name resolves to,
# so one that is not on the host stops the cluster from starting.
function manager_isHostAddress() {

    local address="${1}"
    local ip
    local on_host=
    local -A host_ips=()
    local -a resolved_ips=()

    while IFS= read -r ip; do
        if cert_isIP "${ip}"; then
            host_ips["${ip,,}"]=1
        fi
    done < <(cert_hostAddresses)

    if cert_isIP "${address}"; then
        resolved_ips=("${address}")
    elif [ -n "${address}" ]; then
        mapfile -t resolved_ips < <(getent ahosts "${address}" 2>/dev/null | awk '{print $1}' | sort -u)
    fi

    for ip in "${resolved_ips[@]}"; do
        [ -n "${ip}" ] || continue
        if [ -n "${host_ips[${ip,,}]}" ]; then
            on_host=1
        elif [[ ! "${ip}" =~ ^127\. ]] && [ "${ip}" != "::1" ]; then
            return 1
        fi
    done

    [ -n "${on_host}" ]

}

function manager_configure(){

    local ip hosts=

    common_logger -d "Configuring Wazuh manager."

    # The pairs were placed before the package created the wazuh-manager group. On RPM
    # the package resolver runs before the package fixes their owner, so it is run again
    # once the owner is right. --upgrade never creates a CA or issues a pair.
    eval "chown root:wazuh-manager ${manager_cert_path} ${manager_cert_path}/*.pem ${debug}"
    eval "chmod 750 ${manager_cert_path} ${debug}"
    eval "chmod 640 ${manager_cert_path}/*.pem ${debug}"
    common_logger -d "Running the Wazuh manager credentials resolver again now that ${manager_cert_path} belongs to wazuh-manager."
    eval "${manager_resolver} --upgrade -H /var/wazuh-manager ${debug}"

    for ip in "${indexer_node_ips[@]}"; do
        hosts+="${hosts:+, }\"https://${ip}:9200\""
    done
    manager_setConf /indexer/hosts "[${hosts}]"

}

# Replaces the value at a JSON pointer of the manager configuration file, using the byte
# range wazuh-manager-conf reports for it, so the comments and the other sections stay as
# they are. The value is YAML: strings go quoted and lists in brackets.
function manager_setConf() {

    local pointer="${1}"
    local value="${2}"
    local range tmp_file

    # A pointer that is not in the file gives an empty list with exit code 0.
    range=$("${manager_conf_tool}" -f "${manager_conf_file}" locate "${pointer}" 2>&1)
    if [[ ! "${range}" =~ \"begin\":([0-9]+),\"end\":([0-9]+) ]]; then
        common_logger -e "Could not find ${pointer} in ${manager_conf_file}: ${range}"
        installCommon_rollBack
        exit 1
    fi

    # cat keeps the owner and the mode of the file. The copy holds the cluster key: mktemp makes it private.
    if ! { tmp_file=$(mktemp) \
        && { head -c "${BASH_REMATCH[1]}" "${manager_conf_file}" && printf '%s' "${value}" \
            && tail -c "+$((BASH_REMATCH[2] + 1))" "${manager_conf_file}"; } > "${tmp_file}" \
        && cat "${tmp_file}" > "${manager_conf_file}"; }; then
        rm -f "${tmp_file}"
        common_logger -e "Could not set ${pointer} in ${manager_conf_file}."
        installCommon_rollBack
        exit 1
    fi
    rm -f "${tmp_file}"

}

# Stops the installation when the manager would refuse the edited configuration file.
function manager_validateConf() {

    local output

    if ! output=$("${manager_conf_tool}" -f "${manager_conf_file}" --skip-file-checks validate 2>&1); then
        common_logger -e "The Wazuh manager configuration file ${manager_conf_file} is not valid: ${output}"
        installCommon_rollBack
        exit 1
    fi
    common_logger -d "${output}"

}

# The manager package issues remoted.pem on an all-in-one install, with the addresses it finds
# on the host. Addresses given with -as|--agent-san go to WAZUH_MANAGER_REMOTED_CERT_SANS in
# the manager local.env. It replaces the discovered list, so the host addresses go in too.
function manager_setRemotedSans() {

    local san value
    local -a sans=()

    if [ "${#agent_san[@]}" -eq 0 ]; then
        return 0
    fi

    while IFS= read -r san; do
        [ -n "${san}" ] || continue
        if cert_isIP "${san}"; then
            sans+=("IP:${san}")
        else
            sans+=("DNS:${san}")
        fi
    done < <(printf '%s\n' "${agent_san[@]}"; cert_hostAddresses)

    value=$(printf '%s\n' "${sans[@]}" | awk '!seen[$0]++' | paste -sd, -)
    manager_setLocalEnv WAZUH_MANAGER_REMOTED_CERT_SANS "${value}"
    common_logger -d "Agent listener addresses: ${value}"

}

# Same for the Server API certificate, apid.pem: addresses given with -ap|--api-san go to
# WAZUH_MANAGER_APID_CERT_SANS. The package always adds loopback.
function manager_setApidSans() {

    local san value
    local -a sans=()

    if [ "${#api_san[@]}" -eq 0 ]; then
        return 0
    fi

    while IFS= read -r san; do
        [ -n "${san}" ] || continue
        if cert_isIP "${san}"; then
            sans+=("IP:${san}")
        else
            sans+=("DNS:${san}")
        fi
    done < <(printf '%s\n' "${api_san[@]}"; cert_hostAddresses)

    value=$(printf '%s\n' "${sans[@]}" | awk '!seen[$0]++' | paste -sd, -)
    manager_setLocalEnv WAZUH_MANAGER_APID_CERT_SANS "${value}"
    common_logger -d "Server API addresses: ${value}"

}

# On an all-in-one install the only client of the Server API is the Wazuh dashboard of this
# host, so the API listens on loopback only, like the Wazuh indexer. The package ships api.yaml
# with every option commented out and does not start the service, so this applies on the first start.
# Addresses given with -ap|--api-san mean other hosts call the API, so it keeps the package default.
function manager_setApiLoopback() {

    if [ "${#api_san[@]}" -ne 0 ]; then
        common_logger -d "Server API addresses given with -ap|--api-san: the Wazuh server API keeps listening on all network interfaces."
        return 0
    fi

    common_logger -d "Setting the Wazuh server API to listen on 127.0.0.1 and ::1 only."
    eval "sed -i -E \"s|^(# )?host:.*|host: ['127.0.0.1', '::1']|\" ${manager_api_conf_file} ${debug}"
    if ! grep -qx "host: \['127.0.0.1', '::1'\]" "${manager_api_conf_file}" 2>/dev/null; then
        common_logger -w "Could not set the host option in ${manager_api_conf_file}. The Wazuh server API listens on all network interfaces."
    fi

}

# Writes one key to the manager local.env before the package is installed.
function manager_setLocalEnv() {

    eval "install -d -o root -g root -m 0750 ${manager_config_path} ${debug}"
    if ! common_envSet "${manager_config_path}/local.env" "${1}" "${2}"; then
        common_logger -e "Could not write ${1} to ${manager_config_path}/local.env."
        exit 1
    fi

}

function manager_install() {

    common_logger "Starting the Wazuh manager installation."

    if [ -n "${offline_install}" ]; then
        download_dir="${offline_packages_path}"
    else
        download_dir="${base_path}/${download_packages_directory}"
    fi

    # Find the downloaded package file
    if [ "${sys_type}" == "yum" ]; then
        package_file=$(ls "${download_dir}"/wazuh-manager*.rpm 2>/dev/null | head -n 1)
        if [ -z "${package_file}" ]; then
            common_logger -e "Wazuh manager package file not found in ${download_dir}."
            exit 1
        fi
        installCommon_yumInstall "${package_file}"
    elif [ "${sys_type}" == "apt-get" ]; then
        package_file=$(ls "${download_dir}"/wazuh-manager*.deb 2>/dev/null | head -n 1)
        if [ -z "${package_file}" ]; then
            common_logger -e "Wazuh manager package file not found in ${download_dir}."
            exit 1
        fi
        installCommon_aptInstall "${package_file}"
    fi

    common_checkInstalled
    if [  "$install_result" != 0  ] || [ -z "${wazuh_installed}" ]; then
        common_logger -e "Wazuh installation failed."
        installCommon_rollBack
        exit 1
    else
        common_logger "Wazuh manager installation finished."
    fi
}

# Places the CA certificate and the pairs of this node from the tar before the package
# is installed, with the names the package expects. The CA has no key, so the package
# uses these pairs and issues none. The deployment CA also signs the indexer pairs, so
# it is the indexer CA too. manager_configure sets the owner once the group exists.
function manager_copyCertificates() {

    common_logger -d "Placing the Wazuh manager certificates."
    eval "install -d -o root -g root -m 0750 ${manager_config_path} ${manager_cert_path} ${debug}"
    eval "install -d -o root -g root -m 0700 ${manager_config_path}/ca ${debug}"
    installCommon_placeFromTar "root-ca.pem" "${manager_config_path}/ca/root-ca.pem" root root 0644
    installCommon_placeFromTar "root-ca.pem" "${manager_cert_path}/root-ca.pem" root root 0640
    installCommon_placeFromTar "root-ca.pem" "${manager_cert_path}/indexer-ca.pem" root root 0640
    installCommon_placeFromTar "${winame}-remoted.pem" "${manager_cert_path}/remoted.pem" root root 0640
    installCommon_placeFromTar "${winame}-remoted-key.pem" "${manager_cert_path}/remoted-key.pem" root root 0640
    installCommon_placeFromTar "${winame}-apid.pem" "${manager_cert_path}/apid.pem" root root 0640
    installCommon_placeFromTar "${winame}-apid-key.pem" "${manager_cert_path}/apid-key.pem" root root 0640

}
