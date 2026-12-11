#!/usr/bin/env python3
"""Remove documented 5.0 agent no-ops from a group agent.conf, preserving all other bytes."""
import argparse
from pathlib import Path
import re
import sys

from migration_common import (CARRY, DROP, NONE, DECIDE, UNKNOWN, GROUPS, UPGRADE, InputError,
                              Report, load_decisions, options, parse_xml, write_run)
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from oneline import vis, print1 as print  # noqa: E402  one visible line per message (oneline.py)

TOP_REMOVED = set('labels client_buffer integration email_alerts reports syslog_output agentless database_output alerts command ruleset rule_test agent-key-polling fluent-forward'.split())
SYSCHECK_REMOVED = set('scan_on_start alert_new_files auto_ignore database prefilter_cmd allow_remote_prefilter_cmd remove_old_diff'.split())
SYNC_REMOVED = set('max_eps max_interval response_timeout queue_size registry_enabled thread_pool'.split())
ENROLLMENT_REMOVED = set('auto_method manager_address port interface_index ssl_cipher server_ca_path agent_certificate_path agent_key_path'.split())
# These are evidenced examples in the supplied guides/transcripts, not a complete agent schema.
KNOWN_LEAVES = {
    ('localfile', 'log_format'), ('localfile', 'location'), ('localfile', 'label'),
    ('syscheck', 'directories'), ('syscheck', 'frequency'), ('sca', 'policies', 'policy'),
    ('sca', 'interval'), ('wodle', 'disabled'), ('wodle', 'interval'), ('wodle', 'run_on_start'),
}
KNOWN_ATTRS = {('agent_config', 'os'), ('agent_config', 'name'), ('agent_config', 'profile'),
               ('directories', 'check_all'), ('directories', 'realtime'), ('label', 'key'), ('wodle', 'name')}
# Windows registry monitoring as the Wazuh 5.0.0 agent reads it (syscheck-config.c, read_reg and the registry_ignore
# entries): windows_registry with these attributes, registry_ignore and registry_ignore_value with arch and type. Carried
# byte for byte, never asked: asking about them looped, since an attribute can only be kept (see the attribute rows).
REGISTRY_ATTRS = ('arch tags recursion_level report_changes restrict_key restrict_value check_all check_sum check_md5sum '
                  'check_sha1sum check_sha256sum check_size check_owner check_group check_perm check_mtime check_type '
                  'diff_size_limit').split()
KNOWN_LEAVES |= {('syscheck', 'windows_registry'), ('syscheck', 'registry_ignore'), ('syscheck', 'registry_ignore_value')}
# A FIM ignore entry (plain, or type="sregex"), which the Wazuh 5.0.0 agent reads as 4.x did (syscheck-config.c, the
# ignore element): carried. As an unknown option the default run took "leave it out" and dropped the group's ignore list.
KNOWN_LEAVES |= {('syscheck', 'ignore')}
KNOWN_ATTRS |= {('windows_registry', x) for x in REGISTRY_ATTRS} | \
    {(t, x) for t in ('registry_ignore', 'registry_ignore_value') for x in ('arch', 'type')}
# Every other syscheck option and attribute the Wazuh 5.0.0 agent reads (syscheck-config.c: Read_Syscheck, read_attr,
# parse_synchronization, parse_diff): carried byte for byte, never asked. As unknown options the default run took "leave
# it out" and the group lost its FIM settings (an option the agent does not read still makes it refuse the syscheck block,
# so leaving out an unknown one stays right).
KNOWN_LEAVES |= {('syscheck', x) for x in (
    'scan_time scan_day disabled skip_nfs skip_dev skip_sys skip_proc nodiff windows_audit_interval process_priority '
    'max_eps max_files_per_second notify_first_scan restart_audit').split()}
KNOWN_LEAVES |= {('syscheck', 'file_limit', x) for x in ('enabled', 'entries')} | \
    {('syscheck', 'registry_limit', x) for x in ('enabled', 'entries')} | \
    {('syscheck', 'whodata', x) for x in ('audit_key', 'startup_healthcheck', 'restart_audit', 'provider', 'queue_size')} | \
    {('syscheck', 'synchronization', x) for x in ('enabled', 'interval', 'integrity_interval')} | \
    {('syscheck', 'diff', x) for x in ('nodiff', 'registry_nodiff')} | \
    {('syscheck', 'diff', t, x) for t in ('disk_quota', 'file_size') for x in ('enabled', 'limit')}
# Log collection, SCA and active response as the Wazuh 5.0.0 agent reads them (localfile-config.c Read_Localfile,
# wmodules-sca.c Read_SCA, os_execd config.c ExecdConfig): carried byte for byte, never asked. As unknown options the
# default run took "leave it out": an event query went (every event of the channel), a command log source lost its
# <command> (the API then refused the group file on every run), SCA switched off came back on.
KNOWN_LEAVES |= {('localfile', x) for x in (
    'command frequency alias only-future-events query target out_format reconnect_time age exclude ignore_binaries '
    'ignore restrict multiline_regex filter').split()}
KNOWN_LEAVES |= {('sca', x) for x in ('enabled', 'scan_on_start', 'max_eps')} | \
    {('sca', 'synchronization', x) for x in ('enabled', 'interval', 'integrity_interval')}
# <active-response> in a group file: the 5.0.0 agent accepts the block (config.c) and its execd reads these from its own
# ossec.conf only, as 4.x did; kept as the person wrote it
KNOWN_LEAVES |= {('active-response', x) for x in ('disabled', 'repeated_offenders', 'allowlist')}
# a Windows event query may be written as XML (a <QueryList>): carried whole, as 4.x reads it
WHOLE = {('localfile', 'query')}
LOCALFILE_ATTRS = {(('localfile', 'only-future-events'), 'max-size'), (('localfile', 'query'), 'type'),
                   (('localfile', 'query'), 'level'), (('localfile', 'out_format'), 'target'),
                   (('localfile', 'ignore'), 'type'), (('localfile', 'restrict'), 'type'),
                   (('localfile', 'filter'), 'field'), (('localfile', 'filter'), 'ignore_if_missing'),
                   (('sca', 'policies', 'policy'), 'enabled')} | \
    {(('localfile', 'multiline_regex'), x) for x in ('match', 'replace', 'timeout')}
# attributes by their element's place in syscheck (an <ignore> elsewhere is another module's)
FIM_ATTRS = {(('syscheck', 'directories'), x) for x in (
    'check_all check_sum check_sha1sum check_md5sum check_sha256sum check_size check_owner check_group check_perm '
    'check_mtime check_inode check_device check_attrs follow_symbolic_link realtime report_changes restrict whodata '
    'recursion_level tags diff_size_limit').split()} | \
    {(p, 'type') for p in (('syscheck', 'ignore'), ('syscheck', 'nodiff'), ('syscheck', 'diff', 'nodiff'),
                           ('syscheck', 'diff', 'registry_nodiff'))} | {(('syscheck', 'diff', 'registry_nodiff'), 'arch')}


# two passes. `pre-upgrade` runs while any agent of the group is 4.x (phase 6): it removes only what makes a
# 4.x agent refuse its whole shared configuration (syscheck prefilter_cmd) or what the 5.0 API refuses (a label
# key starting with "_"), and keeps every option a 4.x agent still applies, such as <client_buffer> (removing it
# shrank a 4.x agent's buffer from 20000 to 5000, E1). `post-upgrade` (phase 11, every agent of the group on 5.0)
# is C1's full clean.
PRE_UPGRADE_REMOVED = {('syscheck', 'prefilter_cmd')}
# Rootcheck/SCA options whose value names a file the agent reads from its etc/shared/ (shared\ on Windows).
FILE_REFERENCES = {('rootcheck', 'system_audit'), ('rootcheck', 'rootkit_files'), ('rootcheck', 'rootkit_trojans'),
                   ('rootcheck', 'windows_audit'), ('rootcheck', 'windows_apps'), ('rootcheck', 'windows_malware'),
                   ('sca', 'policies', 'policy')}
PHASE = {'value': 'post-upgrade'}


def pre_upgrade_removal(node, tags):
    if tuple(tags) in PRE_UPGRADE_REMOVED:
        return NONE, UPGRADE, 'Remove now: a 4.x agent refuses its whole shared configuration when a group file sets it, and 5.0 ignores it.', 'agent.pre-upgrade-remove'
    if node.tag == 'label' and node.attrs.get('key', '').startswith('_'):
        return NONE, GROUPS, 'Remove now: the 5.0 API refuses a reserved label key.', 'agent.invalid-label'
    return None


def referenced_file(value):
    """The file name a rootcheck/SCA option reads from the agent's shared folder, or None."""
    m = re.fullmatch(r'(?:\./|etc/)?shared[/\\]([^/\\]+)', (value or '').strip())
    return m.group(1) if m else None


def removal(node, tags, wodle):
    if PHASE['value'] == 'pre-upgrade':
        return pre_upgrade_removal(node, tags)
    if len(tags) == 1 and tags[0] in TOP_REMOVED:
        repl = {'client_buffer': 'agent/batch; choose batching settings separately',
                'integration': 'notifications plugin; rmig checklist',
                'email_alerts': 'mail-forwarding-reporting.md; rmig checklist',
                'reports': 'mail-forwarding-reporting.md; rmig checklist',
                'syslog_output': 'remote-syslog-output.md',
                'agentless': 'agentless-4x-to-5x.md',
                'ruleset': 'engine content management; rmig',
                'command': '5.0 Active Response definitions'}
        if tags[0] in repl:
            return DROP, GROUPS, 'Remove ignored block; replacement: ' + repl[tags[0]] + '.', 'agent.top-remove'
        return NONE, GROUPS, 'Remove ignored block; no direct replacement. For labels, review group membership (wazuh.agent.groups) as an alternative event key.', 'agent.top-remove'
    if tags[:1] == ['localfile'] and len(tags) == 2:
        if node.tag == 'labels' or (node.tag == 'label' and node.attrs.get('key', '').startswith('_')):
            return NONE, GROUPS, 'Remove rejected labels wrapper/reserved label key; review required event enrichment separately.', 'agent.invalid-label'
    if len(tags) == 2 and tags[0] == 'syscheck' and tags[1] in SYSCHECK_REMOVED:
        return NONE, UPGRADE, 'Remove ignored FIM option; scan always runs on start.', 'agent.syscheck-remove'
    if tags[:2] == ['syscheck', 'synchronization'] and len(tags) == 3 and tags[2] in SYNC_REMOVED:
        return NONE, UPGRADE, 'Remove ignored synchronization option.', 'agent.sync-remove'
    if len(tags) == 2 and tags[0] == 'sca' and tags[1] in ('day', 'wday', 'time', 'skip_nfs'):
        return NONE, UPGRADE, 'Remove ignored option; SCA uses interval.', 'agent.sca-remove'
    if len(tags) == 2 and tags[0] == 'rootcheck' and tags[1] in ('check_files', 'check_trojans', 'rootkit_files'):
        repl = tags[1] != 'rootkit_files'
        return DROP if repl else NONE, UPGRADE, 'Remove; use FIM (syscheck) controls.' if repl else 'Remove unsupported rootkit_files.', 'agent.rootcheck-remove'
    if len(tags) == 1 and node.tag == 'wodle' and wodle in ('cis-cat', 'osquery'):
        return DROP, UPGRADE, 'Remove ignored module; migrate functionality to ' + ('SCA' if wodle == 'cis-cat' else 'IT Hygiene / Syscollector') + ' before distribution.', 'agent.wodle-remove'
    if wodle == 'syscollector' and tags == ['wodle', 'synchronization', 'max_eps']:
        return NONE, UPGRADE, 'Remove ignored syscollector synchronization max_eps.', 'agent.syscollector-remove'
    if tags == ['agent', 'ip_update_interval'] or tags == ['client', 'ip_update_interval']:
        return NONE, UPGRADE, 'Remove ignored ip_update_interval.', 'agent.connection-remove'
    if tags[:-1] in (['client', 'enrollment'], ['agent', 'enrollment'], ['enrollment']) and tags[-1] in ENROLLMENT_REMOVED:
        return NONE, UPGRADE, 'Remove ignored enrollment option; 5.0 uses agent/manager and agent/ssl.', 'agent.enrollment-remove'
    return None


CARRY_FILES = {}


def clean(data, report, source='agent.conf'):
    if isinstance(data, str):
        data = data.encode('utf-8')
    report.record_input(source, data)
    try:
        roots = parse_xml(data)
    except InputError as exc:
        # A file 4.x keeps and serves although it is not well-formed (edited by hand): it cannot be cleaned or carried.
        # Omit is the only answer and it closes the question: no agent.conf is written for the group, which is still
        # created with its agents assigned (the 5.0 default agent.conf stays); a person corrects the file later.
        row = report.add(source, '/$syntax', DECIDE, GROUPS, str(exc) + ' The file cannot be carried: omit leaves it out; the group and its agents are carried.',
                         rule='agent.syntax', option=False)
        choice = report.decide(row, '')
        if choice and choice[0] != 'omit':
            raise InputError('A malformed agent.conf cannot be kept or replaced here; omit leaves it out, or correct it on 4.x and export again.')
        return None
    if any(root.tag != 'agent_config' for root in roots):
        for root in roots:
            report.subtree(source, root, UNKNOWN, GROUPS, 'Expected agent_config roots; no output produced.', 'agent.root')
        return None
    cuts = []

    def visit(node, tags, wodle='', held=False):
        if node.tag == 'wodle':
            wodle = node.attrs.get('name', '')
        rule = removal(node, tags, wodle)
        if rule:
            cls, guide, action, name = rule
            report.subtree(source, node, cls, guide, action, name)
            cuts.append((node.start, node.end))
            return
        if tuple(tags) in WHOLE and node.children and PHASE['value'] != 'pre-upgrade':
            report.subtree(source, node, CARRY, GROUPS, 'Preserve exact bytes: an event query written as XML, read as 4.x reads it.',
                           'agent.keep', output=True)
            return
        client = bool(tags and tags[0] == 'client') and PHASE['value'] != 'pre-upgrade'
        if tags == ['client'] and node.children and PHASE['value'] != 'pre-upgrade':
            row = report.add(source, node.path + '/$centralized-support', DECIDE, GROUPS,
                             'A group client block may be rejected even when its ignored options are removed. Validate centralized support or remove it in a reviewed working copy.',
                             rule='agent.client', option=False)
            report.decide(row, 'confirmed', lambda x: x == 'confirmed')
        for attr, value in node.attrs.items():
            cls = CARRY if (node.tag, attr) in KNOWN_ATTRS or (tuple(tags), attr) in FIM_ATTRS | LOCALFILE_ATTRS \
                or PHASE['value'] == 'pre-upgrade' else UNKNOWN
            row = report.add(source, node.path + '/@' + attr, cls, GROUPS,
                       'Preserved byte for byte; validate selection/attribute on target agents.' if cls == CARRY else
                       'Unspecified attribute preserved byte for byte; check target agent schema.', value, 'agent.attribute', output=True)
            if cls == UNKNOWN:
                choice = report.decide(row, value)
                if choice and choice[0] != 'keep':
                    raise InputError('Unknown agent attributes support keep acknowledgement only; review a working copy to remove or change them.')
        if (not node.children or node.text) and tuple(tags) in FILE_REFERENCES and referenced_file(node.text) \
                and (PHASE['value'] == 'pre-upgrade' or tags[0] == 'rootcheck'):
            name = referenced_file(node.text)
            held_files = CARRY_FILES.get('available')
            if PHASE['value'] == 'pre-upgrade' and held_files is not None and name in held_files:
                CARRY_FILES.setdefault('carry', set()).add(name)
                report.add(source, node.path, CARRY, GROUPS, 'References %s in the group folder: kept, and the file is carried into the 5.0 group folder so 4.x agents still find it.' % name,
                           node.text, 'agent.file-carried', output=True)
            elif PHASE['value'] == 'pre-upgrade' and held_files is not None:
                report.add(source, node.path, CARRY, GROUPS, 'References %s, which the 4.x group folder did not hold either: kept as it was.' % name,
                           node.text, 'agent.file-missing-before', output=True)
            elif PHASE['value'] == 'post-upgrade' and tags[0] == 'rootcheck':
                report.add(source, node.path, NONE, UPGRADE, 'Remove: a rootcheck file a 5.0 agent never reads; delete the carried file from the 5.0 group folder too.',
                           node.text, 'agent.file-reference-remove')
                cuts.append((node.start, node.end))
                CARRY_FILES.setdefault('delete', set()).add(name)
            else:
                report.add(source, node.path, CARRY, GROUPS, 'References %s; keep the file in the group folder.' % name, node.text, 'agent.file-reference', output=True)
            return
        if not node.children or node.text:
            if client:
                cls, action, name = DECIDE, 'Group client content may be rejected; verify centralized-configuration support. Do not rewrite manager addresses automatically.', 'agent.client'
            elif PHASE['value'] == 'pre-upgrade' and tags:
                cls, action, name = CARRY, 'Kept until every agent of the group runs 5.0: the 4.x agents accept and apply their group file as it was. The post-upgrade pass decides it.', 'agent.kept-until-upgrade'
            elif tuple(tags) in KNOWN_LEAVES and (tags[0] != 'wodle' or wodle in ('syscollector', 'docker-listener')):
                cls, action, name = CARRY, 'Preserve exact bytes; this is an evidenced surviving setting, not a full schema check.', 'agent.keep'
            elif not tags and not node.text:
                cls, action, name = CARRY, 'Keep empty agent_config wrapper.', 'agent.keep'
            else:
                cls, action, name = UNKNOWN, 'Unspecified option preserved byte for byte; verify against target agent schema. Unknowns can be fatal.', 'agent.unknown'
            row = report.add(source, node.path, cls, GROUPS,
                             action, node.text, name, output=True)
            if cls in (DECIDE, UNKNOWN):
                decision = report.decide(row, node.text)
                if decision:
                    if decision[0] == 'replace':
                        raise InputError('Agent cleaner supports keep/omit decisions only; edit values in a separate reviewed copy.')
                    if decision[0] == 'omit':
                        cuts.append((node.start, node.end))
        for child in node.children:
            visit(child, tags + [child.tag], wodle, held)
    for root in roots:
        visit(root, [])
    # Only element spans are removed, including their contents, never surrounding whitespace.
    result, last = [], 0
    for start, end in sorted(cuts):
        if start < last:
            continue
        result.append(data[last:start])
        last = end
    result.append(data[last:])
    return b''.join(result)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', help='Group agent.conf')
    parser.add_argument('--out', required=True, help='New output directory')
    parser.add_argument('--decisions', help='JSON keep/omit decisions keyed by report option id')
    parser.add_argument('--phase', choices=('pre-upgrade', 'post-upgrade'), default='post-upgrade',
                        help='pre-upgrade while any agent of the group is 4.x (phase 6); post-upgrade once all run 5.0 (phase 11)')
    parser.add_argument('--group-dir', help='the 4.x group folder; referenced files it holds are carried (pre-upgrade)')
    parser.add_argument('--default-group', action='store_true', help='this is the default group: carry its stock rootcheck *.txt files for 4.x agents (pre-upgrade) or list them for deletion (post-upgrade)')
    args = parser.parse_args(argv)
    try:
        PHASE['value'] = args.phase
        CARRY_FILES.clear()
        gdir = Path(args.group_dir) if args.group_dir else None
        if gdir is not None:
            CARRY_FILES['available'] = {p.name for p in gdir.iterdir() if p.is_file() and p.name not in ('agent.conf', 'merged.mg', 'ar.conf')}
        report = Report(load_decisions(args.decisions))
        converted = clean(Path(args.input).read_bytes(), report)
        if args.default_group and gdir is not None:
            stock_txt = sorted(n for n in CARRY_FILES.get('available', ()) if n.endswith('.txt'))
            if args.phase == 'pre-upgrade':
                CARRY_FILES.setdefault('carry', set()).update(stock_txt)
            else:
                CARRY_FILES.setdefault('delete', set()).update(stock_txt)
        files = report.files()
        if converted is not None:
            files['agent.conf'] = converted
        for name in sorted(CARRY_FILES.get('carry', ())):
            files['carry/' + name] = (gdir / name).read_bytes()
        if CARRY_FILES.get('delete'):
            files['delete-from-group.txt'] = ('\n'.join(sorted(CARRY_FILES['delete'])) + '\n').encode()
        write_run(args.out, files, [args.input] + ([args.decisions] if args.decisions else []))
        print('Wrote candidate and masked reports to ' + str(args.out))
        return 2 if any(not r['resolved'] for r in report.rows) else 0
    except (InputError, OSError, UnicodeDecodeError) as exc:
        print('Conversion refused: ' + (str(exc) if isinstance(exc, InputError) else 'check paths and UTF-8 encoding.'), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
