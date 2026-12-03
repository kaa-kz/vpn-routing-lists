#!/usr/bin/env python3
"""Bounded DoH collector and offline, configuration-bound STUN compiler.

No remote execution, client edits, periodic refresh, or implicit activation.
Candidate policy values are explicit and hashed; no main DenyList modifications.
"""
from __future__ import annotations

import argparse
import concurrent.futures
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import urllib.request
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOT = ROOT / "data/denylist/stun-endpoints"
RESOLVERS = {"google": "https://dns.google/resolve", "cloudflare": "https://cloudflare-dns.com/dns-query"}
IP_SAN_ENDPOINTS = {"google": {"8.8.8.8"}, "cloudflare": {"1.1.1.1"}}
QTYPES = {"A": 1, "AAAA": 28}
EXPECTED = {
    "myip.addr.tools": ("domain-suffix:addr.tools", "udp", 3478),
    "stun.l.google.com": ("domain-suffix:stun.l.google.com", "udp", 19302),
}
VERSION = "0.5.0"
MAX_HISTORY_SNAPSHOTS = 32
MAX_HISTORY_MANIFEST_BYTES = 65536


class ValidationError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ValidationError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def instant(value):
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError) as exc:
        raise ValidationError("invalid timestamp") from exc
    require(result.tzinfo is not None, "timestamp requires timezone")
    return result.timestamp()


def domain(value):
    require(isinstance(value, str), "domain must be text")
    result = value.rstrip(".").lower()
    require(len(result) <= 253 and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", result), "invalid domain")
    require(all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in result.split(".")), "invalid domain label")
    return result


def load_config(catalog_path, policy_path):
    catalog, policy = read_json(catalog_path), read_json(policy_path)
    require(catalog.get("schema") == "vpn-stun-endpoint-candidate-catalog/v1", "catalog schema")
    require(policy.get("schema") == "vpn-stun-endpoint-candidate-policy/v1", "policy schema")
    require(catalog.get("status") == policy.get("status") == "proposed_not_activated", "candidate status required")
    validate_adapter(policy)
    endpoints = catalog.get("endpoints", [])
    require(isinstance(endpoints, list) and 1 <= len(endpoints) <= 16, "bounded approved endpoint definitions required")
    names, ids = set(), set()
    for item in endpoints:
        name = domain(item.get("qname"))
        require(name == item["qname"], "noncanonical endpoint")
        source = item.get("canonical_source_id", "").split(":", 1)
        require(len(source) == 2 and source[0] in {"exact-domain", "domain-suffix"} and domain(source[1]) == source[1] and (name == source[1] or source[0] == "domain-suffix" and name.endswith("." + source[1])), "endpoint canonical source mismatch")
        require(item.get("transport") == "udp" and type(item.get("port")) is int and 1 <= item["port"] <= 65535, "endpoint scope mismatch")
        require(item.get("id") == f"stun:{name}:udp:{item['port']}", "endpoint ID mismatch")
        require(name not in names and item["id"] not in ids, "duplicate endpoint")
        names.add(name); ids.add(item["id"])
    require(set(policy.get("resolvers", [])) == set(RESOLVERS) and len(policy["resolvers"]) == 2, "resolver scope mismatch")
    for resolver in RESOLVERS: resolver_transport(policy, resolver)
    require(set(policy.get("query_types", [])) == set(QTYPES) and len(policy["query_types"]) == 2, "both DNS families required")
    for name in ("request_timeout_seconds", "max_response_bytes", "max_records_per_response", "max_cname_depth", "max_addresses_per_endpoint_family", "max_snapshot_age_seconds", "max_stale_seconds"):
        require(type(policy.get(name)) is int and policy[name] > 0, f"invalid positive limit: {name}")
    require(policy["request_timeout_seconds"] <= 30 and policy["max_response_bytes"] <= 1048576, "collector limits too large")
    require(type(policy.get("allow_empty_family")) is bool, "explicit empty-family policy required")
    excluded = [ipaddress.ip_network(x, strict=True) for x in policy.get("excluded_cidrs", [])]
    require(all(any(ipaddress.ip_address(a) in n for n in excluded) for a in policy["public_addresses"]), "public addresses missing exclusions")
    require(type(policy.get("max_history_snapshots", 32)) is int and 1 <= policy.get("max_history_snapshots", 32) <= 128, "history limit")
    # Derived in memory only. Snapshot provenance remains bound to original files.
    policy["_qnames"] = sorted(names)
    return catalog, policy


def validate_adapter(policy):
    require(isinstance(policy.get("server_id"), str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", policy["server_id"]), "invalid server identity")
    require(isinstance(policy.get("table"), str) and re.fullmatch(r"[a-z][a-z0-9_]{0,62}", policy["table"]), "invalid owned table")
    interfaces = policy.get("forward_interfaces", [policy.get("bridge")])
    require(isinstance(interfaces, list) and 0 <= len(interfaces) <= 8 and len(set(interfaces)) == len(interfaces), "invalid forward interfaces")
    require(all(isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", x) for x in interfaces), "invalid interface literal")
    require("bridge" not in policy or policy["bridge"] in interfaces, "legacy bridge mismatch")
    require(policy.get("hook_priority", 5) == 5, "only qualified hook priority 5")
    require(isinstance(policy.get("public_addresses"), list) and 1 <= len(policy["public_addresses"]) <= 16, "public identity required")
    for address in policy["public_addresses"]:
        require(str(ipaddress.ip_address(address)) == address, "noncanonical public identity")
    for field in ("state_root", "install_root", "runtime_config_path"):
        if field in policy:
            value = policy[field]
            require(isinstance(value, str) and re.fullmatch(r"/[A-Za-z0-9_./-]+", value) and all(x not in {"", ".", ".."} for x in value[1:].split("/")), "invalid absolute adapter path")
    if "unit_prefix" in policy:
        require(re.fullmatch(r"[a-z][a-z0-9-]{0,39}", policy["unit_prefix"]), "invalid unit prefix")
    return policy


def immutable_file(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    if os.name == "posix":
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)


def workspace_output(path, artifact_root=None):
    root = Path(artifact_root).resolve() if artifact_root is not None else ROOT
    result = Path(path).resolve()
    require(result != root and result.is_relative_to(root), "output must be inside project workspace/artifact root")
    for parent in (Path(path), *Path(path).parents):
        if parent == root: break
        require(not parent.is_symlink() and not (hasattr(parent, "is_junction") and parent.is_junction()), "output symlink/junction")
    return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValidationError("DoH redirects are forbidden")


def transport_metadata(resolver, transport=None, peer_ip=None):
    """Fixed logical resolver + explicit TLS identity; never a general proxy."""
    require(resolver in RESOLVERS, "unapproved resolver transport")
    transport = {"mode": "hostname"} if transport is None else transport
    require(isinstance(transport, dict), "invalid resolver transport")
    host = urllib.parse.urlsplit(RESOLVERS[resolver]).hostname
    if transport.get("mode") == "hostname":
        require(set(transport) == {"mode"} and peer_ip is None, "hostname transport fields")
        return {"mode": "hostname", "http_host": host, "tls_reference_host": host}
    require(set(transport) == {"mode", "connect_ip"} and transport.get("mode") == "ip_san", "invalid IP-SAN transport fields")
    address = transport["connect_ip"]
    require(isinstance(address, str) and address in IP_SAN_ENDPOINTS[resolver], "unapproved resolver transport IP")
    require(peer_ip is None or peer_ip == address, "DoH peer IP mismatch")
    return {"mode": "ip_san", "connect_ip": address, "peer_ip": peer_ip, "tls_reference_ip": address, "http_host": host}


def resolver_transport(policy, resolver):
    mapping = policy.get("resolver_transport", {})
    require(isinstance(mapping, dict) and set(mapping) <= set(RESOLVERS), "invalid resolver transport mapping")
    spec = mapping.get(resolver, {"mode": "hostname"})
    metadata = transport_metadata(resolver, spec)
    if metadata["mode"] == "ip_san":
        address = ipaddress.ip_address(metadata["connect_ip"])
        require(any(address in ipaddress.ip_network(net) for net in policy.get("excluded_cidrs", [])), "resolver transport IP must be an administrative exclusion")
    return dict(spec)


def read_doh_response(response, max_bytes, metadata):
    require(response.status == 200, "unexpected DoH response; redirects forbidden")
    ages = response.headers.get_all("Age", [])
    require(len(ages) <= 1, "duplicate HTTP Age")
    age_text = ages[0] if ages else "0"
    require(re.fullmatch(r"[0-9]{1,10}", age_text) and int(age_text) <= 2147483647, "invalid HTTP Age")
    raw = response.read(max_bytes + 1)
    require(len(raw) <= max_bytes, "DoH response exceeds limit")
    result = json.loads(raw)
    require(isinstance(result, dict), "invalid DoH JSON object")
    # Transport metadata always replaces untrusted response JSON fields.
    result["HttpAgeSeconds"] = int(age_text)
    result["CollectorTransport"] = metadata
    return result


def query(resolver, name, qtype, timeout, max_bytes, transport=None):
    require(resolver in RESOLVERS and domain(name) == name and qtype in QTYPES, "unapproved query")
    require(type(timeout) is int and 0 < timeout <= 30 and type(max_bytes) is int and 0 < max_bytes <= 1048576, "query limits")
    metadata = transport_metadata(resolver, transport)
    params = {"name": name, "type": qtype, "cd": "false", "do": "false"}
    if resolver == "google":
        params["edns_client_subnet"] = "0.0.0.0/0"
    url = RESOLVERS[resolver] + "?" + urllib.parse.urlencode(params)
    headers = {"Accept": "application/dns-json", "User-Agent": "vpn-stun-candidate/" + VERSION}
    if metadata["mode"] == "ip_san":
        context = ssl.create_default_context()
        require(context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED, "TLS verification required")
        # IP literal is the TLS reference identity: OpenSSL checks the IP SAN,
        # with no DNS SNI. HTTP Host remains the fixed logical provider inside TLS.
        connection = http.client.HTTPSConnection(metadata["connect_ip"], port=443, timeout=timeout, context=context)
        try:
            connection.connect()
            peer = str(ipaddress.ip_address(connection.sock.getpeername()[0]))
            metadata = transport_metadata(resolver, transport, peer_ip=peer)
            headers["Host"] = metadata["http_host"]
            endpoint = urllib.parse.urlsplit(url)
            connection.request("GET", endpoint.path + "?" + endpoint.query, headers=headers)
            response = connection.getresponse()
            return read_doh_response(response, max_bytes, metadata)
        finally:
            connection.close()
    request = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=timeout) as response:
        require(response.geturl() == url, "unexpected DoH response URL")
        return read_doh_response(response, max_bytes, metadata)


def collect(catalog_path, policy_path, output, artifact_root=None):
    catalog, policy = load_config(catalog_path, policy_path)
    output = workspace_output(output, artifact_root)
    require(not Path(output).exists(), "snapshot already exists")
    def one(spec):
        name, qtype, resolver = spec
        transport = resolver_transport(policy, resolver)
        record = {"qname": name, "qtype": qtype, "resolver": resolver, "resolver_url": RESOLVERS[resolver], "observed_at": utc_now(), "transport": transport_metadata(resolver, transport)}
        try:
            args = [sys.executable, str(Path(__file__).resolve()), "_query", resolver, name, qtype, str(policy["request_timeout_seconds"]), str(policy["max_response_bytes"]), "--transport-json", json.dumps(transport, sort_keys=True, separators=(",", ":"))]
            result = subprocess.run(args, capture_output=True, timeout=policy["request_timeout_seconds"] + 2, check=False)
            require(result.returncode == 0, "DoH subprocess failed")
            require(len(result.stdout) <= policy["max_response_bytes"] + 8192, "query output exceeds limit")
            response = json.loads(result.stdout)
            expected = transport_metadata(resolver, transport, peer_ip=transport.get("connect_ip"))
            require(response.get("CollectorTransport") == expected, "subprocess transport provenance mismatch")
            record.update(status="ok", response=response, transport=expected)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            record.update(status="error", error=type(exc).__name__)
        return record
    specs = [(x["qname"], q, r) for x in catalog["endpoints"] for q in sorted(QTYPES) for r in sorted(RESOLVERS)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        records = list(executor.map(one, specs))
    snapshot = {"schema": "vpn-stun-doh-snapshot/v1", "collector_version": VERSION, "created_at": utc_now(), "catalog_sha256": digest(Path(catalog_path).read_bytes()), "policy_sha256": digest(Path(policy_path).read_bytes()), "observations": records, "scope": "all answer records returned by these queries; not all worldwide addresses"}
    data = encoded(snapshot)
    immutable_file(output, data)
    return {"snapshot": str(output), "sha256": digest(data), "observations": len(records), "errors": sum(r["status"] != "ok" for r in records)}


def selected_evidence(domains_path, allow_path, catalog):
    selected, allow = set(), []
    for line in Path(domains_path).read_text(encoding="utf-8-sig").splitlines():
        if line.strip() and not line.startswith("#"):
            fields = line.split()
            require(len(fields) == 2, "malformed domain evidence")
            selected.add(fields[0] + ":" + fields[1])
    for item in catalog["endpoints"]:
        require(item["canonical_source_id"] in selected, "canonical source absent from selected BLOCK evidence")
    for line in Path(allow_path).read_text(encoding="utf-8-sig").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split()
        require(len(fields) == 4 and fields[2] == "SERVER_ALLOW" and fields[0] in {"exact-domain", "domain-suffix", "ipv4-cidr", "ipv6-cidr"}, "malformed ALLOW evidence")
        value = domain(fields[1]) if fields[0] in {"exact-domain", "domain-suffix"} else ipaddress.ip_network(fields[1], strict=True)
        allow.append((fields[0], value))
    return allow


def name_allowed(name, allow):
    return any(isinstance(v, str) and (name == v or kind == "domain-suffix" and name.endswith("." + v)) for kind, v in allow)


def snapshot_records(snapshot, catalog_hash, policy_hash, policy, now):
    require(snapshot.get("schema") == "vpn-stun-doh-snapshot/v1", "snapshot schema")
    require(snapshot.get("catalog_sha256") == catalog_hash and snapshot.get("policy_sha256") == policy_hash, "snapshot provenance hash mismatch")
    created = instant(snapshot.get("created_at"))
    require(0 <= now - created <= policy["max_snapshot_age_seconds"], "snapshot age/future timestamp rejected")
    expected = {(n, q, r) for n in policy.get("_qnames", EXPECTED) for q in QTYPES for r in RESOLVERS}
    result = {}
    for obs in snapshot.get("observations", []):
        key = (obs.get("qname"), obs.get("qtype"), obs.get("resolver"))
        require(key in expected and key not in result, "unexpected or duplicate observation")
        require(obs.get("resolver_url") == RESOLVERS[key[2]], "resolver provenance mismatch")
        spec = resolver_transport(policy, key[2])
        expected_transport = transport_metadata(key[2], spec, peer_ip=spec.get("connect_ip") if obs.get("status") == "ok" else None)
        if "transport" not in obs:
            require(spec["mode"] == "hostname", "missing IP-SAN transport provenance")
            if isinstance(obs.get("response"), dict) and "CollectorTransport" in obs["response"]:
                require(obs["response"]["CollectorTransport"] == expected_transport, "response transport provenance mismatch")
        else:
            require(obs["transport"] == expected_transport, "transport provenance mismatch")
            if obs.get("status") == "ok":
                require(isinstance(obs.get("response"), dict) and obs["response"].get("CollectorTransport") == expected_transport, "response transport provenance mismatch")
        observed = instant(obs.get("observed_at"))
        require(observed <= created and 0 <= now - observed <= policy["max_snapshot_age_seconds"], "observation timestamp rejected")
        require(obs.get("status") in {"ok", "error"}, "invalid observation status")
        result[key] = obs
    require(set(result) == expected, "incomplete resolver/family matrix")
    return result


def response_addresses(obs, policy, allow, now, allow_stale, only_unexpired=False):
    require(obs["status"] == "ok", "DNS collection error; reviewed LKG required")
    response = obs.get("response")
    require(isinstance(response, dict) and type(response.get("Status")) is int and response["Status"] == 0, "DNS non-NOERROR response")
    http_age = response.get("HttpAgeSeconds", 0)
    require(type(http_age) is int and 0 <= http_age <= 2147483647, "invalid HTTP Age")
    require(response.get("TC") is False and response.get("CD") is False, "truncated or validation-disabled response")
    question = response.get("Question")
    require(isinstance(question, list) and len(question) == 1 and isinstance(question[0], dict) and domain(question[0].get("name")) == obs["qname"] and type(question[0].get("type")) is int and question[0]["type"] == QTYPES[obs["qtype"]], "DNS question mismatch")
    answers = response.get("Answer", [])
    require(isinstance(answers, list) and len(answers) <= policy["max_records_per_response"], "invalid/oversize RRset")
    cnames, records = {}, []
    for answer in answers:
        require(isinstance(answer, dict), "invalid answer")
        owner = domain(answer.get("name"))
        ttl = answer.get("TTL")
        require(type(ttl) is int and 0 <= ttl <= 2147483647, "invalid TTL")
        kind = answer.get("type")
        require(type(kind) is int, "invalid RR type")
        if kind == 5:
            target = domain(answer.get("data"))
            require(owner not in cnames or cnames[owner] == (target, ttl), "ambiguous CNAME")
            cnames[owner] = (target, ttl)
        elif kind in (1, 28):
            address = ipaddress.ip_address(answer.get("data"))
            require(kind == QTYPES[obs["qtype"]] and address.version == (4 if kind == 1 else 6), "RR family mismatch")
            special_v6 = address.version == 6 and any(address in ipaddress.ip_network(net) for net in ("64:ff9b::/96", "64:ff9b:1::/48", "2001:20::/28", "2001:10::/28"))
            require(address.is_global and not address.is_multicast and not address.is_unspecified and not address.is_reserved and not address.is_loopback and not address.is_link_local and not getattr(address, "is_site_local", False) and not special_v6 and not getattr(address, "ipv4_mapped", None) and not getattr(address, "sixtofour", None) and not getattr(address, "teredo", None), "non-public/transition address rejected")
            records.append((owner, address, ttl))
        elif kind != 46:  # RRSIG may be returned despite DO=false; keep raw evidence, never use as IP.
            raise ValidationError("unexpected answer record type")
    chain, seen, inherited_ttl = [], set(), None
    name = obs["qname"]
    while True:
        require(name not in seen and len(chain) <= policy["max_cname_depth"], "CNAME loop/depth")
        seen.add(name); chain.append(name)
        require(not name_allowed(name, allow), "SERVER_ALLOW domain conflict")
        if name not in cnames:
            break
        name, ttl = cnames[name]
        inherited_ttl = ttl if inherited_ttl is None else min(inherited_ttl, ttl)
    require(set(cnames).issubset(seen), "unrelated CNAME record")
    excluded = [ipaddress.ip_network(x, strict=True) for x in policy["excluded_cidrs"]]
    result, stale = [], False
    for owner, address, ttl in records:
        require(owner == name, "unrelated/inconsistent address owner")
        require(not any(address in net for net in excluded if address.version == net.version), "control-plane exclusion conflict")
        require(not any(not isinstance(net, str) and address.version == net.version and address in net for _, net in allow), "SERVER_ALLOW IP conflict")
        effective_ttl = max(0, (min(ttl, inherited_ttl) if inherited_ttl is not None else ttl) - http_age)
        expires = instant(obs["observed_at"]) + effective_ttl
        if now >= expires:
            if only_unexpired:
                continue
            require(allow_stale and now - expires <= policy["max_stale_seconds"], "DNS TTL expired; explicit bounded stale review required")
            stale = True
        result.append((str(address), expires))
    return result, stale


def render_nft(tuples, bridge, table="vpn_stun_endpoints", priority=5):
    # All literals below come from validated ipaddress/integers and fixed adapter binding.
    v4 = sorted({(x["address"], x["port"]) for x in tuples if x["family"] == 4}, key=lambda x: (int(ipaddress.ip_address(x[0])), x[1]))
    v6 = sorted({(x["address"], x["port"]) for x in tuples if x["family"] == 6}, key=lambda x: (int(ipaddress.ip_address(x[0])), x[1]))
    interfaces = [bridge] if isinstance(bridge, str) else bridge
    require(re.fullmatch(r"[a-z][a-z0-9_]{0,62}", table) and priority == 5, "unsafe nft adapter")
    require(isinstance(interfaces, list) and all(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", x) for x in interfaces), "unsafe interface")
    lines = [f"table inet {table} {{"]
    for family, values in ((4, v4), (6, v6)):
        lines += [f"  set deny{family} {{", f"    type ipv{family}_addr . inet_service", "    elements = { " + ", ".join(f"{a} . {p}" for a, p in values) + " }", "  }"]
    for hook in (("output", "forward") if interfaces else ("output",)):
        lines += [f"  chain {hook}_enforce {{", f"    type filter hook {hook} priority 5; policy accept;"]
        for interface in (sorted(interfaces) if hook == "forward" else [None]):
            scope = f'iifname "{interface}" ' if interface is not None else ""
            for family, keyword in ((4, "ip"), (6, "ip6")):
                lines.append(f"    ct direction original {scope}meta l4proto udp {keyword} daddr . udp dport @deny{family} @th,64,16 0x0001 @th,96,32 0x2112a442 counter drop")
        lines.append("  }")
    lines.append("}")
    return ("\n".join(lines) + "\n").encode("ascii")


def history_reference(path, artifact_root=None):
    """History references are canonical POSIX paths relative to this project only."""
    require(isinstance(path, str) and path and "\\" not in path and ":" not in path and "\0" not in path, "invalid history reference path")
    parts = path.split("/")
    require(all(part not in {"", ".", ".."} and part == part.rstrip(" .") for part in parts), "history reference path traversal/noncanonical component")
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
    require(all(not re.search(r'[<>"|?*\x00-\x1f]', part) and part.split(".")[0].upper() not in reserved for part in parts), "history reference reserved/invalid path component")
    root = Path(artifact_root).resolve() if artifact_root is not None else ROOT
    candidate = root.joinpath(*parts)
    require(candidate.suffix == ".json", "history reference must be a JSON snapshot")
    # Reject symlinks/junctions as well as traversal, even when their target is local.
    for ancestor in (candidate, *candidate.parents):
        if ancestor == root:
            break
        require(not ancestor.is_symlink() and not (hasattr(ancestor, "is_junction") and ancestor.is_junction()), "history reference symlink/junction rejected")
    resolved = candidate.resolve()
    require(resolved.is_relative_to(root) and resolved != root, "history reference escapes project")
    return resolved


def reviewed_history(history_path, reviewed_hash, previous_path, previous_hash, current_created, catalog_hash, policy_hash, policy, now, artifact_root=None):
    entries = []
    if history_path is not None:
        with Path(history_path).open("rb") as stream:
            raw = stream.read(MAX_HISTORY_MANIFEST_BYTES + 1)
        require(len(raw) <= MAX_HISTORY_MANIFEST_BYTES, "history manifest too large")
        require(re.fullmatch(r"[0-9a-f]{64}", reviewed_hash or "") and digest(raw) == reviewed_hash, "history reviewed hash mismatch")
        manifest = json.loads(raw)
        require(isinstance(manifest, dict) and set(manifest) == {"schema", "snapshots"} and manifest["schema"] == "vpn-stun-reviewed-history/v1", "history manifest schema")
        rows = manifest["snapshots"]
        require(isinstance(rows, list) and 1 <= len(rows) <= policy.get("max_history_snapshots", MAX_HISTORY_SNAPSHOTS), "history snapshot count outside bound")
        for row in rows:
            require(isinstance(row, dict) and set(row) == {"path", "sha256"}, "invalid history snapshot record")
            entries.append((history_reference(row["path"], artifact_root), row["sha256"], "history_ttl_overlap"))
    else:
        require(reviewed_hash is None, "history hash without file")
    if previous_path is not None:
        entries.append((Path(previous_path).resolve(), previous_hash, "previous_ttl_overlap"))
    else:
        require(previous_hash is None, "previous hash without file")
    require(len(entries) <= policy.get("max_history_snapshots", MAX_HISTORY_SNAPSHOTS), "combined history/previous snapshot count exceeds bound")
    seen_paths, seen_hashes, result = set(), set(), []
    for path, expected_hash, source in entries:
        require(re.fullmatch(r"[0-9a-f]{64}", expected_hash or ""), "invalid historical snapshot hash")
        require(path not in seen_paths and expected_hash not in seen_hashes, "duplicate historical snapshot path/hash")
        seen_paths.add(path); seen_hashes.add(expected_hash)
        raw = path.read_bytes()
        require(digest(raw) == expected_hash, "previous reviewed hash mismatch" if source == "previous_ttl_overlap" else "history snapshot reviewed hash mismatch")
        snapshot = json.loads(raw)
        require(isinstance(snapshot, dict), "invalid historical snapshot")
        require(instant(snapshot.get("created_at")) <= current_created, "previous snapshot is newer than current snapshot" if source == "previous_ttl_overlap" else "history snapshot is newer than current snapshot")
        observations = snapshot_records(snapshot, catalog_hash, policy_hash, policy, now)
        result.append({"sha256": expected_hash, "source": source, "created_at": snapshot["created_at"], "observations": observations})
    return sorted(result, key=lambda x: (instant(x["created_at"]), x["sha256"]))


def compile_candidate(catalog_path, policy_path, snapshot_path, reviewed_sha256, domains_path, allow_path, output, now=None, allow_stale=False, lkg_path=None, lkg_reviewed_sha256=None, previous_path=None, previous_reviewed_sha256=None, history_path=None, history_reviewed_sha256=None, artifact_root=None):
    output = workspace_output(output, artifact_root)
    catalog, policy = load_config(catalog_path, policy_path)
    catalog_hash, policy_hash = digest(Path(catalog_path).read_bytes()), digest(Path(policy_path).read_bytes())
    raw = Path(snapshot_path).read_bytes()
    require(re.fullmatch(r"[0-9a-f]{64}", reviewed_sha256 or "") and digest(raw) == reviewed_sha256, "snapshot reviewed hash mismatch")
    now_text = now or utc_now()
    clock = instant(now_text)
    snapshot = json.loads(raw)
    observations = snapshot_records(snapshot, catalog_hash, policy_hash, policy, clock)
    lkg = None
    if lkg_path is not None:
        require(allow_stale, "LKG fallback requires explicit --allow-stale")
        old_raw = Path(lkg_path).read_bytes()
        require(digest(old_raw) == lkg_reviewed_sha256, "LKG reviewed hash mismatch")
        lkg = snapshot_records(json.loads(old_raw), catalog_hash, policy_hash, policy, clock)
    else:
        require(lkg_reviewed_sha256 is None, "LKG hash without file")
    history = reviewed_history(history_path, history_reviewed_sha256, previous_path, previous_reviewed_sha256, instant(snapshot.get("created_at")), catalog_hash, policy_hash, policy, clock, artifact_root)
    allow = selected_evidence(domains_path, allow_path, catalog)
    tuples, provenance, degraded = {}, [], False
    for endpoint in sorted(catalog["endpoints"], key=lambda x: x["id"]):
        require(not name_allowed(endpoint["qname"], allow), "SERVER_ALLOW endpoint conflict")
        for qtype in sorted(QTYPES):
            family_addresses = set()
            for resolver in sorted(RESOLVERS):
                key = (endpoint["qname"], qtype, resolver)
                obs = observations[key]
                fallback = obs["status"] == "error" or (isinstance(obs.get("response"), dict) and obs["response"].get("Status") in (2, 5))
                used_lkg = False
                if fallback:
                    require(lkg is not None, "partial resolver failure; reviewed LKG required, not empty output")
                    obs = lkg[key]; used_lkg = True
                addresses, stale = response_addresses(obs, policy, allow, clock, allow_stale)
                degraded |= stale or used_lkg
                provenance.append({"qname": key[0], "qtype": qtype, "resolver": resolver, "used_lkg": used_lkg, "stale": stale, "addresses": sorted(a for a, _ in addresses)})
                for address, expires in addresses:
                    family_addresses.add(address)
                    tuple_key = (address, endpoint["port"])
                    value = {"address": address, "family": ipaddress.ip_address(address).version, "transport": "udp", "port": endpoint["port"], "endpoint_id": endpoint["id"], "expires_at_epoch": expires}
                    if tuple_key not in tuples or expires > tuples[tuple_key]["expires_at_epoch"]:
                        tuples[tuple_key] = value
            require(family_addresses or policy["allow_empty_family"], "empty address family forbidden by candidate policy")
            require(len(family_addresses) <= policy["max_addresses_per_endpoint_family"], "address count exceeds candidate policy")
    retained, previous_retained = set(), set()
    current_keys = set(tuples)
    if history:
        by_name = {item["qname"]: item for item in catalog["endpoints"]}
        for old in history:
            for key, obs in sorted(old["observations"].items()):
                # All historical evidence is revalidated; only TTL-expired records
                # are skipped. Errors, conflicts and hostile addresses fail closed.
                addresses, _ = response_addresses(obs, policy, allow, clock, False, only_unexpired=True)
                endpoint = by_name[key[0]]
                provenance.append({"qname": key[0], "qtype": key[1], "resolver": key[2], "source": old["source"], "snapshot_sha256": old["sha256"], "used_lkg": False, "stale": False, "addresses": sorted(a for a, _ in addresses), "address_expiries": [{"address": a, "expires_at_epoch": expiry} for a, expiry in sorted(addresses)]})
                for address, expires in addresses:
                    tuple_key = (address, endpoint["port"])
                    value = {"address": address, "family": ipaddress.ip_address(address).version, "transport": "udp", "port": endpoint["port"], "endpoint_id": endpoint["id"], "expires_at_epoch": expires}
                    if tuple_key not in current_keys:
                        retained.add(tuple_key)
                        if old["source"] == "previous_ttl_overlap":
                            previous_retained.add(tuple_key)
                    # Preserve until the last actual reviewed observation expires;
                    # never manufacture now+TTL or discard a longer valid RRset.
                    if tuple_key not in tuples or expires > tuples[tuple_key]["expires_at_epoch"]:
                        tuples[tuple_key] = value
        for endpoint in catalog["endpoints"]:
            for family in (4, 6):
                size = sum(x["endpoint_id"] == endpoint["id"] and x["family"] == family for x in tuples.values())
                require(size <= policy["max_addresses_per_endpoint_family"], "retained union exceeds address count policy")
    ordered = sorted(tuples.values(), key=lambda x: (x["family"], int(ipaddress.ip_address(x["address"])), x["port"]))
    require(ordered, "empty endpoint payload forbidden")
    files = {"policy.nft": render_nft(ordered, policy.get("forward_interfaces", [policy.get("bridge")]), policy["table"]), "rollback.nft": ("delete table inet " + policy["table"] + "\n").encode("ascii"), "endpoints.json": encoded(ordered)}
    manifest = {"schema": "vpn-stun-candidate/v1", "status": "local_candidate_not_activated", "deployable": False, "canonical_integration": "pending", "compiler_version": VERSION, "server_id": policy["server_id"], "evaluated_at": now_text, "freshness": "degraded_reviewed_stale_or_lkg" if degraded else "fresh_at_compile", "catalog_sha256": catalog_hash, "policy_sha256": policy_hash, "snapshot_sha256": reviewed_sha256, "lkg_snapshot_sha256": lkg_reviewed_sha256, "domains_sha256": digest(Path(domains_path).read_bytes()), "allow_sha256": digest(Path(allow_path).read_bytes()), "tuple_count": len(ordered), "observations": provenance, "file_sha256": {name: digest(value) for name, value in files.items()}, "warnings": ["No server syntax check or deployment performed.", "DoH snapshots are finite observations, not all worldwide endpoints.", "Existing owned table must be backed up; rollback.nft is initial-install removal only.", "No periodic refresh or automatic stale expiry is installed.", "Domain ALLOW on shared IP cannot be proven from these DNS observations.", "Candidate expires according to its DNS evidence; recheck freshness at activation.", "No paired client semantics or canonical deployment integration is claimed."]}
    manifest["server_id"] = policy["server_id"]
    manifest["table"] = policy["table"]
    manifest["previous_snapshot_sha256"] = previous_reviewed_sha256
    manifest["packet_match"] = {"transport": "udp", "stun_type": "0x0001", "magic_cookie": "0x2112a442", "type_transport_offset_bits": 64, "cookie_transport_offset_bits": 96, "hook_priority": 5}
    manifest["previous_retained_tuple_count"] = len(previous_retained)
    manifest["previous_retention"] = "single_reviewed_snapshot_unexpired_only_original_expiry" if previous_path is not None else "not_requested"
    manifest["history_manifest_sha256"] = history_reviewed_sha256
    manifest["history_snapshot_limit"] = policy.get("max_history_snapshots", MAX_HISTORY_SNAPSHOTS)
    manifest["history_snapshots"] = [{k: old[k] for k in ("sha256", "source", "created_at")} for old in history]
    manifest["historical_retained_tuple_count"] = len(retained)
    manifest["history_retention"] = "all_unexpired_reviewed_observations_max_original_expiry" if history else "not_requested"
    manifest["warnings"].append("History retention is limited to the explicit reviewed manifest plus --previous (32 total); no automatic history discovery or scheduled update service exists.")
    files["manifest.json"] = encoded(manifest)
    files["SHA256SUMS"] = "".join(f"{digest(value)}  {name}\n" for name, value in sorted(files.items())).encode("ascii")
    target = Path(output)
    target.mkdir(parents=True, exist_ok=False)
    for name, value in files.items():
        immutable_file(target / name, value)
    return {"candidate": str(target), "tuple_count": len(ordered), "freshness": manifest["freshness"], "manifest_sha256": digest(files["manifest.json"])}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", default=str(DEFAULT_ROOT / "catalog.json"))
    parser.add_argument("--policy", help="Explicit server policy; no production server default")
    commands = parser.add_subparsers(dest="command", required=True)
    c = commands.add_parser("collect"); c.add_argument("--output", required=True)
    c = commands.add_parser("compile")
    for name in ("snapshot", "reviewed-sha256", "domains", "allow", "output"):
        c.add_argument("--" + name, required=True)
    c.add_argument("--now"); c.add_argument("--allow-stale", action="store_true")
    c.add_argument("--lkg"); c.add_argument("--lkg-reviewed-sha256")
    c.add_argument("--previous"); c.add_argument("--previous-reviewed-sha256")
    c.add_argument("--history"); c.add_argument("--history-reviewed-sha256")
    c = commands.add_parser("_query", help=argparse.SUPPRESS)
    c.add_argument("resolver", choices=sorted(RESOLVERS)); c.add_argument("qname"); c.add_argument("qtype", choices=sorted(QTYPES))
    c.add_argument("timeout", type=int); c.add_argument("max_bytes", type=int)
    c.add_argument("--transport-json")
    args = parser.parse_args(argv)
    try:
        if args.command == "_query":
            require(0 < args.timeout <= 30 and 0 < args.max_bytes <= 1048576, "query limits")
            require(args.transport_json is None or len(args.transport_json) <= 256, "transport argument bound")
            result = query(args.resolver, args.qname, args.qtype, args.timeout, args.max_bytes, json.loads(args.transport_json) if args.transport_json else None)
        elif args.command == "collect":
            result = collect(args.catalog, args.policy, args.output)
        else:
            result = compile_candidate(args.catalog, args.policy, args.snapshot, args.reviewed_sha256, args.domains, args.allow, args.output, args.now, args.allow_stale, args.lkg, args.lkg_reviewed_sha256, args.previous, args.previous_reviewed_sha256, args.history, args.history_reviewed_sha256)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
