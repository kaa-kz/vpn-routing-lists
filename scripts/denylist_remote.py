"""Qualified SSH transport for project DenyList operations.

This module is intentionally not an independent CLI. It is called by denylistctl.
A current explicit user command routed to denylist_policy is the operator authority;
this module enforces technical preflight, checksum/syntax/rollback and post-verify only.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

class RemoteError(RuntimeError):
    pass

@dataclass
class RemoteSession:
    server_id: str
    target: str
    privileged_prefix: str
    adapter: dict[str, Any]

# Direct DenyList operations inherit the bounded direct-path defaults.  An
# alternate route must be selected by a future transport context, not inferred
# from a transient banner timeout.
SSH_OPTS=(
    "-o","BatchMode=yes",
    "-o","StrictHostKeyChecking=yes",
    "-o","ConnectTimeout=30",
    "-o","ServerAliveInterval=15",
    "-o","ServerAliveCountMax=3",
    "-o","ConnectionAttempts=1",
    "-o","ProxyJump=none",
    "-o","ProxyCommand=none",
)

def _exe(name:str)->str:
    path=shutil.which(name)
    if not path: raise RemoteError(f"Не найден локальный {name}; remote operation невозможна")
    return path

def _run(argv:list[str], *, input_text:str|None=None, timeout:int=120, check:bool=True)->subprocess.CompletedProcess[str]:
    try:
        cp=subprocess.run(argv,input=input_text,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise RemoteError(f"Команда transport не выполнена: {argv[0]}: {exc}") from exc
    if check and cp.returncode:
        err=(cp.stderr or cp.stdout).strip()
        raise RemoteError(f"Remote command failed rc={cp.returncode}: {err[-1200:]}")
    return cp

def parse_target_overrides(values:list[str]|None)->dict[str,str]:
    result={}
    for raw in values or []:
        if '=' not in raw: raise RemoteError('--ssh-target must be server_id=ssh_target')
        sid,target=raw.split('=',1); sid=sid.strip(); target=target.strip()
        if not sid or not target or sid in result: raise RemoteError(f'invalid duplicate --ssh-target: {raw}')
        result[sid]=target
    return result

def target_for(server_id:str, adapter:dict[str,Any], overrides:dict[str,str])->str:
    if server_id in overrides: return overrides[server_id]
    alias=adapter.get('ssh_alias')
    if alias: return str(alias)
    address=adapter.get('address'); user=adapter.get('ssh_user')
    if not address: raise RemoteError(f'{server_id}: no ssh_alias/address in server adapter')
    return f'{user}@{address}' if user else str(address)

def ssh(target:str, script:str, *, timeout:int=120, check:bool=True)->subprocess.CompletedProcess[str]:
    return _run([_exe('ssh'),*SSH_OPTS,target,script],timeout=timeout,check=check)

def scp(local:Path,target:str,remote_path:str,*,recursive:bool=False,timeout:int=180)->None:
    argv=[_exe('scp'),*SSH_OPTS]
    if recursive: argv.append('-r')
    argv.extend([str(local),f'{target}:{remote_path}'])
    _run(argv,timeout=timeout)

def _root_script(session:RemoteSession, script:str)->str:
    quoted=shlex.quote(script)
    if session.privileged_prefix:
        return f"{session.privileged_prefix} bash -lc {quoted}"
    return f"bash -lc {quoted}"

def preflight(server_id:str, adapter:dict[str,Any], overrides:dict[str,str])->RemoteSession:
    target=target_for(server_id,adapter,overrides)
    identity=ssh(target,"printf 'uid=%s\\n' \"$(id -u)\"; if [ -r /etc/vpn-denylist/adapter.env ]; then . /etc/vpn-denylist/adapter.env; printf 'adapter=%s\\n' \"${VPN_DENYLIST_SERVER_ID-}\"; else printf 'adapter=absent\\n'; fi",timeout=25)
    vals={}
    for line in identity.stdout.splitlines():
        if '=' in line:
            k,v=line.split('=',1); vals[k.strip()]=v.strip()
    uid=vals.get('uid')
    if uid is None: raise RemoteError(f'{server_id}: SSH identity preflight returned no uid')
    prefix=''
    if uid!='0':
        ssh(target,"sudo -n true",timeout=20)
        prefix='sudo -n'
    recorded=vals.get('adapter')
    if recorded not in (None,'','absent',server_id):
        raise RemoteError(f'{server_id}: remote adapter identity mismatch: {recorded!r}')
    return RemoteSession(server_id,target,prefix,adapter)

def _interfaces(adapter:dict[str,Any])->str:
    values=(adapter.get('topology') or {}).get('interfaces')
    if not isinstance(values,list): return ''
    clean=[]
    for x in values:
        if isinstance(x,str) and re.fullmatch(r'[A-Za-z0-9_.:-]+',x): clean.append(x)
    return ' '.join(clean)

def install_and_apply(session:RemoteSession, release_dir:Path, manifest:dict[str,Any], installer:Path, updater:Path)->dict[str,Any]:
    version=str(manifest.get('release_version') or '')
    if not re.fullmatch(r'\d+\.\d+\.\d+',version): raise RemoteError('invalid release version in manifest')
    remote_tmp=ssh(session.target,"mktemp -d /tmp/vpn-denylistctl.XXXXXX",timeout=20).stdout.strip()
    if not re.fullmatch(r'/tmp/vpn-denylistctl\.[A-Za-z0-9._-]+',remote_tmp):
        raise RemoteError(f'unexpected remote temp path: {remote_tmp!r}')
    try:
        allowlist=manifest.get('server_transfer_allowlist')
        if not isinstance(allowlist,list) or not allowlist:
            raise RemoteError('manifest.server_transfer_allowlist missing/invalid')
        required={'domains.txt','ipv4-cidrs.txt','ipv6-cidrs.txt','allow-exceptions.txt','method1-dnsmasq-blocked.conf','suricata.rules','manifest.json','SHA256SUMS'}
        if not required.issubset(set(allowlist)):
            raise RemoteError('server_transfer_allowlist does not contain required server payload')
        with tempfile.TemporaryDirectory(prefix='denylist-transfer-') as td:
            staged=Path(td)/'payload'; staged.mkdir()
            for name in allowlist:
                if not isinstance(name,str) or '/' in name or '\\' in name or name in {'.','..'}:
                    raise RemoteError(f'invalid server_transfer_allowlist entry: {name!r}')
                src=release_dir/name
                if not src.is_file(): raise RemoteError(f'missing transfer payload: {name}')
                shutil.copy2(src,staged/name)
            scp(staged,session.target,f'{remote_tmp}/payload',recursive=True)
        scp(installer,session.target,f'{remote_tmp}/install-denylist-methods.sh')
        scp(updater,session.target,f'{remote_tmp}/apply-denylist-release.sh')
        interfaces=_interfaces(session.adapter)
        install_cmd=f"chmod 700 {shlex.quote(remote_tmp)}/install-denylist-methods.sh {shlex.quote(remote_tmp)}/apply-denylist-release.sh; {shlex.quote(remote_tmp)}/install-denylist-methods.sh --server-id {shlex.quote(session.server_id)}"
        if interfaces: install_cmd+=f" --interfaces {shlex.quote(interfaces)}"
        install_cp=ssh(session.target,_root_script(session,install_cmd),timeout=420)
        apply_cmd=f"{shlex.quote(remote_tmp)}/apply-denylist-release.sh --payload {shlex.quote(remote_tmp+'/payload')} --release {shlex.quote(version)}"
        apply_cp=ssh(session.target,_root_script(session,apply_cmd),timeout=420)
        verified=verify(session,release_dir,manifest)
        backup=None
        m=re.search(r'\bbackup=([^\s]+)',apply_cp.stdout)
        if m: backup=m.group(1)
        return {'server_id':session.server_id,'target':session.target,'install_output':install_cp.stdout.strip()[-1200:],'apply_output':apply_cp.stdout.strip()[-1600:],'backup':backup,'verify':verified}
    finally:
        ssh(session.target,f"rm -rf -- {shlex.quote(remote_tmp)}",timeout=30,check=False)

def verify(session:RemoteSession, release_dir:Path, manifest:dict[str,Any])->dict[str,Any]:
    version=str(manifest.get('release_version'))
    expected_server=session.server_id
    script=f'''set -euo pipefail
ROOT=/etc/vpn-denylist
. "$ROOT/adapter.env"
[ "$VPN_DENYLIST_SERVER_ID" = {shlex.quote(expected_server)} ]
REL="$ROOT/releases/{version}"
[ -d "$REL" ]
(cd "$REL" && sha256sum -c SHA256SUMS >/dev/null)
grep -Fqx 'server={expected_server}' /var/lib/vpn-denylist/active-release
grep -Fqx 'release={version}' /var/lib/vpn-denylist/active-release
for svc in "$VPN_DENYLIST_METHOD1_DNS_SERVICE" "$VPN_DENYLIST_METHOD1_FIREWALL_SERVICE" "$VPN_DENYLIST_METHOD3_OBSERVER_SERVICE" "$VPN_DENYLIST_METHOD3_ENFORCER_SERVICE"; do systemctl is-active --quiet "$svc"; done
printf 'DENYLIST_VERIFY_OK server=%s release=%s\\n' "$VPN_DENYLIST_SERVER_ID" {shlex.quote(version)}
'''
    cp=ssh(session.target,_root_script(session,script),timeout=120)
    if 'DENYLIST_VERIFY_OK' not in cp.stdout: raise RemoteError(f'{expected_server}: remote verify marker missing')
    return {'status':'passed','server_id':expected_server,'release_id':version,'output':cp.stdout.strip()[-600:]}

def rollback_snapshot(session:RemoteSession,snapshot:str)->dict[str,Any]:
    if not snapshot.startswith('/var/backups/vpn-denylist/') or any(x in snapshot for x in ('..','\n','\r')):
        raise RemoteError('snapshot must be an exact /var/backups/vpn-denylist/<name> path')
    script=f'''set -euo pipefail
B={shlex.quote(snapshot)}
[ -f "$B/policy-files.tar" ]
. /etc/vpn-denylist/adapter.env
for svc in "$VPN_DENYLIST_METHOD3_ENFORCER_SERVICE" "$VPN_DENYLIST_METHOD3_OBSERVER_SERVICE" "$VPN_DENYLIST_METHOD1_FIREWALL_SERVICE" "$VPN_DENYLIST_METHOD1_DNS_SERVICE"; do systemctl stop "$svc" >/dev/null 2>&1 || true; done
tar -xpf "$B/policy-files.tar" -C /
systemctl daemon-reload
. /etc/vpn-denylist/adapter.env
[ -f "$B/m1-dns.was-active" ] && systemctl restart "$VPN_DENYLIST_METHOD1_DNS_SERVICE" || true
[ -f "$B/m1-fw.was-active" ] && systemctl restart "$VPN_DENYLIST_METHOD1_FIREWALL_SERVICE" || true
[ -f "$B/m3-observer.was-active" ] && systemctl restart "$VPN_DENYLIST_METHOD3_OBSERVER_SERVICE" || true
[ -f "$B/m3-enforcer.was-active" ] && systemctl restart "$VPN_DENYLIST_METHOD3_ENFORCER_SERVICE" || true
printf 'DENYLIST_ROLLBACK_OK server=%s snapshot=%s\\n' "$VPN_DENYLIST_SERVER_ID" "$B"
'''
    cp=ssh(session.target,_root_script(session,script),timeout=240)
    if 'DENYLIST_ROLLBACK_OK' not in cp.stdout: raise RemoteError('rollback marker missing')
    return {'status':'passed','server_id':session.server_id,'snapshot':snapshot,'output':cp.stdout.strip()[-800:]}
