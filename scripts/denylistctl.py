#!/usr/bin/env python3
"""Project-local centralized DenyList compiler and qualified orchestrator.

Local build is deterministic/offline. Live apply/verify/rollback use the qualified
scripts/denylist_remote.py transport plus server adapters. The current explicit
user command is the operation authority; lifecycle/readiness metadata cannot add
a second approval gate. Remote execution remains fail-closed on technical
identity/access/checksum/syntax/rollback/post-verify failures.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import sys
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

__version__ = "1.9.0"
__updated_at__ = "2026-08-28T00:00:00+03:00"
__change_history__ = (
    ("2026-08-16T19:18:00+03:00", "1.0.0", "architecture scaffold with remote mutation disabled"),
    ("2026-08-16T19:20:16+03:00", "1.0.1", "strict semver and safe multi-server version-root release resolution"),
    ("2026-08-17T12:44:44+03:00", "1.1.0", "TLD compaction, typed Suricata Method 3 renderer and server-only checksums"),
    ("2026-08-17T13:29:22+03:00", "1.1.1", "source-reference validation and header-free Shadowrocket fragment"),
    ("2026-08-17T13:29:22+03:00", "1.1.2", "catalog/schema hashes and selection/overlap evidence in candidate manifest"),
    ("2026-08-17T13:56:40+03:00", "1.1.3", "omit redundant nocase from normalized Suricata http.host buffers"),
    ("2026-08-17T14:40:00+03:00", "1.2.0", "require the operator-approved suffix-wide 2ip.ru allow exception"),
    ("2026-08-17T14:40:00+03:00", "1.2.1", "render ATAKAN Method 1 dnsmasq suffix payload while retaining topology-owned .ru"),
    ("2026-08-18T12:04:41+03:00", "1.3.0", "full-release replacement workflow and Method 1 suppression beneath suffix SERVER_ALLOW"),
    ("2026-08-18T18:53:36+03:00", "1.4.0", "post-build Shadowrocket first-match precedence audit"),
    ("2026-08-20T17:02:44+03:00", "1.6.0", "explicit catalog-authorized multi-label suffix output compaction"),
    ("2026-08-20T17:34:20+03:00", "1.7.0", "unified common policy candidate without server-specific selector overrides"),
    ("2026-08-27T00:00:00+03:00", "1.8.0", "external rule-ID server overlays with global default and effective-policy hashes"),
    ("2026-08-28T00:00:00+03:00", "1.9.0", "qualified SSH apply/verify orchestration; current user command authority; per-server rule and allow-exception overlays"),
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = PROJECT_ROOT / "data" / "denylist" / "catalog.json"
CATALOG_SCHEMA_PATH = PROJECT_ROOT / "data" / "denylist" / "catalog.schema.json"
ADAPTERS_PATH = PROJECT_ROOT / "data" / "denylist" / "server-adapters.json"
DEFAULT_RELEASE_ROOT = PROJECT_ROOT / "data" / "denylist" / "releases"
DEFAULT_CANDIDATE_ROOT = PROJECT_ROOT / "data" / "denylist" / "candidates"
GLOBAL_POLICY_PATH = PROJECT_ROOT / "data" / "denylist" / "policies" / "global.json"
OVERLAY_PERMISSIONS_PATH = PROJECT_ROOT / "data" / "denylist" / "policies" / "override-permissions.json"
SERVER_OVERLAY_ROOT = PROJECT_ROOT / "data" / "denylist" / "policies" / "servers"
_RESOLVER_SPEC = importlib.util.spec_from_file_location("vpn_denylist_policy_resolver", PROJECT_ROOT / "scripts" / "resolve_denylist_policy.py")
if _RESOLVER_SPEC is None or _RESOLVER_SPEC.loader is None:
    raise RuntimeError("Cannot load resolve_denylist_policy.py")
POLICY_RESOLVER = importlib.util.module_from_spec(_RESOLVER_SPEC)
_RESOLVER_SPEC.loader.exec_module(POLICY_RESOLVER)
_REMOTE_SPEC = importlib.util.spec_from_file_location("vpn_denylist_remote", PROJECT_ROOT / "scripts" / "denylist_remote.py")
if _REMOTE_SPEC is None or _REMOTE_SPEC.loader is None:
    raise RuntimeError("Cannot load denylist_remote.py")
DENYLIST_REMOTE = importlib.util.module_from_spec(_REMOTE_SPEC)
# dataclasses inspects sys.modules during module execution.
sys.modules[_REMOTE_SPEC.name] = DENYLIST_REMOTE
_REMOTE_SPEC.loader.exec_module(DENYLIST_REMOTE)
DOMAIN_RE = re.compile(r"^(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
COMMON_POLICY_ID = "common"


class DenylistError(RuntimeError):
    pass


def load_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise DenylistError(f"Не найден файл: {path}") from exc
    except json.JSONDecodeError as exc:
        raise DenylistError(f"Некорректный JSON {path}: {exc}") from exc


def canonical_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if value.startswith("."):
        value = value[1:]
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise DenylistError(f"Некорректное доменное имя: {value!r}") from exc
    if not DOMAIN_RE.fullmatch(value):
        raise DenylistError(f"Некорректное доменное имя: {value!r}")
    return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sorted_unique(values: Iterable[str]) -> list[str]:
    return sorted(set(values))


def validate_catalog(catalog: dict[str, Any], adapters: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if catalog.get("schema") != "vpn-central-denylist/v1":
        errors.append("catalog.schema должен быть vpn-central-denylist/v1")
    if catalog.get("canonical") is not True:
        errors.append("catalog.canonical должен быть true")

    source_ids = {item.get("id") for item in catalog.get("sources", []) if item.get("id")}
    set_ids: set[str] = set()
    rule_ids: set[str] = set()
    for rule_set in catalog.get("rule_sets", []):
        set_id = rule_set.get("id")
        if not set_id or set_id in set_ids:
            errors.append(f"duplicate/empty set id: {set_id!r}")
        set_ids.add(set_id)
        if rule_set.get("server_policy") != "SERVER_BLOCK" or rule_set.get("client_policy") != "DIRECT":
            errors.append(f"set {set_id}: требуется SERVER_BLOCK/DIRECT")
        for rule in rule_set.get("rules", []):
            rule_id = rule.get("id")
            if not rule_id or rule_id in rule_ids:
                errors.append(f"duplicate/empty rule id: {rule_id!r}")
            rule_ids.add(rule_id)
            source_refs = rule.get("source_refs", [])
            if not source_refs:
                errors.append(f"{rule_id}: source_refs обязателен")
            for source_ref in source_refs:
                if source_ref not in source_ids:
                    errors.append(f"{rule_id}: неизвестный source_ref {source_ref!r}")
            try:
                rule_type = rule.get("type")
                value = rule.get("value", "")
                if rule_type in {"exact-domain", "domain-suffix"}:
                    if canonical_domain(value) != value:
                        errors.append(f"{rule_id}: домен не канонический")
                elif rule_type == "ipv4-cidr":
                    if ipaddress.ip_network(value, strict=True).version != 4:
                        errors.append(f"{rule_id}: ожидался IPv4 CIDR")
                elif rule_type == "ipv6-cidr":
                    if ipaddress.ip_network(value, strict=True).version != 6:
                        errors.append(f"{rule_id}: ожидался IPv6 CIDR")
                else:
                    errors.append(f"{rule_id}: неподдерживаемый type {rule_type!r}")
            except (DenylistError, ValueError) as exc:
                errors.append(f"{rule_id}: {exc}")

    # Allow exceptions are canonical catalog records. Their enabled state is policy, not a hardcoded safety permission.
    exceptions = {item.get("id"): item for item in catalog.get("global_allow_exceptions", []) if item.get("id")}
    for item_id, item in exceptions.items():
        if item.get("type") not in {"exact-domain", "domain-suffix"}:
            errors.append(f"{item_id}: unsupported allow-exception type {item.get('type')!r}")
        try:
            if canonical_domain(item.get("value", "")) != item.get("value"):
                errors.append(f"{item_id}: allow-exception domain is not canonical")
        except DenylistError as exc:
            errors.append(f"{item_id}: {exc}")

    adapter_ids = set(adapters.get("servers", {}))
    override_ids = set(catalog.get("server_overrides", {}))
    if adapter_ids != override_ids:
        errors.append(f"server override/adapter ids differ: catalog-only={sorted(override_ids-adapter_ids)}, adapters-only={sorted(adapter_ids-override_ids)}")
    for server_id, override in catalog.get("server_overrides", {}).items():
        for field in ("disabled_set_ids", "disabled_rule_ids", "extra_allow_exception_ids"):
            if override.get(field):
                errors.append(f"{server_id}: individual policy override {field} is prohibited; use the common catalog policy")
        for set_id in override.get("disabled_set_ids", []):
            if set_id not in set_ids:
                errors.append(f"{server_id}: unknown disabled set {set_id}")
        for rule_id in override.get("disabled_rule_ids", []):
            if rule_id not in rule_ids:
                errors.append(f"{server_id}: unknown disabled rule {rule_id}")
    return errors


def effective_policy(
    catalog: dict[str, Any],
    server_id: str,
    *,
    selected_rule_ids: set[str] | None = None,
    selected_allow_exception_ids: set[str] | None = None,
    overlay_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if server_id == COMMON_POLICY_ID:
        override = {
            "enabled": True,
            "denylist_allowed": False,
            "disabled_set_ids": [],
            "disabled_rule_ids": [],
            "extra_allow_exception_ids": [],
            "note": "Common policy candidate; bind to a selected server adapter only after operator selection.",
        }
    else:
        try:
            override = catalog["server_overrides"][server_id]
        except KeyError as exc:
            raise DenylistError(f"Неизвестный server id: {server_id}") from exc
    disabled_sets = set(override.get("disabled_set_ids", []))
    disabled_rules = set(override.get("disabled_rule_ids", []))
    globally_disabled_sets = [item["id"] for item in catalog["rule_sets"] if not item.get("enabled")]
    if selected_rule_ids is not None:
        # External overlay resolution is authoritative for rule selection.
        # Legacy catalog server override arrays remain empty for compatibility.
        disabled_sets = set()
        disabled_rules = set()
    domain_records: list[dict[str, Any]] = []
    ipv4: list[str] = []
    ipv6: list[str] = []
    for rule_set in catalog["rule_sets"]:
        if selected_rule_ids is None:
            if not rule_set.get("enabled") or rule_set["id"] in disabled_sets:
                continue
        for rule in rule_set.get("rules", []):
            if selected_rule_ids is None:
                if not rule.get("enabled") or rule["id"] in disabled_rules:
                    continue
            elif rule["id"] not in selected_rule_ids:
                continue
            rule_type, value = rule["type"], rule["value"]
            if rule_type in {"exact-domain", "domain-suffix"}:
                domain_records.append({
                    "id": rule["id"],
                    "type": rule_type,
                    "value": value,
                    "server_policy": rule_set["server_policy"],
                    "client_policy": rule_set["client_policy"],
                    "source_refs": rule.get("source_refs", []),
                    "origin": rule_set["id"],
                    "output_compact_children": rule.get("output_compact_children", False),
                })
            elif rule_type == "ipv4-cidr":
                ipv4.append(value)
            elif rule_type == "ipv6-cidr":
                ipv6.append(value)
    if selected_allow_exception_ids is None:
        exceptions = [item for item in catalog["global_allow_exceptions"] if item.get("enabled")]
    else:
        known_exception_ids = {item.get("id") for item in catalog["global_allow_exceptions"]}
        unknown_exception_ids = selected_allow_exception_ids - known_exception_ids
        if unknown_exception_ids:
            raise DenylistError("Unknown selected allow-exception IDs: " + ", ".join(sorted(unknown_exception_ids)))
        exceptions = [item for item in catalog["global_allow_exceptions"] if item.get("id") in selected_allow_exception_ids]
    # An intentionally enabled single-label suffix represents a complete TLD.
    # An ordinary multi-label suffix may compact children only when the catalog
    # marks that exact rule output_compact_children=true. Keep child records in
    # the canonical catalog for provenance while avoiding redundant payload rows.
    compact_suffixes = {
        item["value"] for item in domain_records
        if item["type"] == "domain-suffix"
        and ("." not in item["value"] or item["output_compact_children"])
    }
    emitted_records: list[dict[str, Any]] = []
    suppressed_records: list[dict[str, str]] = []
    for item in domain_records:
        covered_by = next(
            (suffix for suffix in sorted(compact_suffixes) if item["value"] != suffix and item["value"].endswith("." + suffix)),
            None,
        )
        if covered_by:
            suppressed_records.append({
                "id": item["id"],
                "type": item["type"],
                "value": item["value"],
                "covered_by": f"domain-suffix:{covered_by}",
            })
        else:
            emitted_records.append(item)

    unique_records: dict[tuple[str, str], dict[str, Any]] = {}
    for item in emitted_records:
        key = (item["type"], item["value"])
        existing = unique_records.get(key)
        if existing is None:
            unique_records[key] = item
        else:
            existing["source_refs"] = sorted_unique(existing["source_refs"] + item["source_refs"])
    domain_records = sorted(unique_records.values(), key=lambda item: (item["type"], item["value"]))
    return {
        "server_id": server_id,
        "server_override": override,
        "domains": [(item["type"], item["value"]) for item in domain_records],
        "domain_records": domain_records,
        "source_domain_count": len({(item["type"], item["value"]) for item in emitted_records}) + len(suppressed_records),
        "suppressed_domains": sorted(suppressed_records, key=lambda item: (item["type"], item["value"])),
        "selection_summary": {
            "globally_disabled_set_ids": sorted(globally_disabled_sets),
            "server_disabled_set_ids": sorted(disabled_sets),
            "server_disabled_rule_ids": sorted(disabled_rules),
            "policy_mode": (overlay_meta or {}).get("policy_mode", "global"),
            "overlay_id": (overlay_meta or {}).get("overlay_id"),
            "overlay_version": (overlay_meta or {}).get("overlay_version"),
            "enabled_by_overlay": (overlay_meta or {}).get("enabled_by_overlay", []),
            "disabled_by_overlay": (overlay_meta or {}).get("disabled_by_overlay", []),
            "allow_exceptions_enabled_by_overlay": (overlay_meta or {}).get("allow_exceptions_enabled_by_overlay", []),
            "allow_exceptions_disabled_by_overlay": (overlay_meta or {}).get("allow_exceptions_disabled_by_overlay", []),
        },
        "ipv4": sorted_unique(ipv4),
        "ipv6": sorted_unique(ipv6),
        "exceptions": sorted(exceptions, key=lambda item: (item["type"], item["value"])),
    }


def stable_sid(stable_id: str, protocol: str, action: str, used: set[int]) -> int:
    material = f"{stable_id}\0{protocol}\0{action}".encode("utf-8")
    sid = 4_000_000 + (int(hashlib.sha256(material).hexdigest()[:8], 16) % 1_000_000_000)
    if sid in used:
        raise DenylistError(f"Коллизия Suricata SID {sid} для {stable_id}/{protocol}/{action}")
    used.add(sid)
    return sid


def suricata_lines(policy: dict[str, Any]) -> tuple[list[str], dict[str, int]]:
    lines: list[str] = []
    used_sids: set[int] = set()
    counts = {"pass": 0, "drop": 0, "tls": 0, "http": 0}

    records: list[tuple[str, dict[str, Any]]] = []
    for item in policy["exceptions"]:
        if item["type"] in {"exact-domain", "domain-suffix"}:
            records.append(("pass", item))
    records.extend(("drop", item) for item in policy["domain_records"])

    for action, item in records:
        domain = item["value"]
        stable_id = item["id"]
        for protocol, port, buffer_name in (("tls", 443, "tls.sni"), ("http", 80, "http.host")):
            nocase = "nocase; " if protocol == "tls" else ""
            selector = (
                f'content:"{domain}"; {nocase}startswith; endswith;'
                if item["type"] == "exact-domain"
                else f'dotprefix; content:".{domain}"; {nocase}endswith;'
            )
            sid = stable_sid(stable_id, protocol, action, used_sids)
            lines.append(
                f'{action} {protocol} any any -> any {port} '
                f'(msg:"VPN denylist {action} {item["type"]} {domain}"; '
                f'flow:to_server,established; {buffer_name}; {selector} sid:{sid}; rev:1;)'
            )
            counts[action] += 1
            counts[protocol] += 1
    counts["total"] = len(lines)
    counts["sid_min"] = min(used_sids) if used_sids else 0
    counts["sid_max"] = max(used_sids) if used_sids else 0
    return lines, counts


def selector_covers(domains: list[tuple[str, str]], hostname: str) -> bool:
    return any(
        value == hostname if kind == "exact-domain" else (hostname == value or hostname.endswith("." + value))
        for kind, value in domains
    )


def overlap_warnings(policy: dict[str, Any]) -> list[str]:
    warnings: list[str] = []
    for allow in policy["exceptions"]:
        if allow["type"] not in {"exact-domain", "domain-suffix"}:
            continue
        value = allow["value"]
        for kind, denied in policy["domains"]:
            overlaps = (
                value == denied
                or (kind == "domain-suffix" and value.endswith("." + denied))
                or (allow["type"] == "domain-suffix" and denied.endswith("." + value))
            )
            if overlaps:
                warnings.append(
                    f'{allow["id"]} overlaps {kind}:{denied}; global allow must be evaluated first'
                )
    return sorted_unique(warnings)


def acceptance_plan(policy: dict[str, Any], server_id: str) -> dict[str, Any]:
    allowed = ["2ip.ru", "www.2ip.ru", "speedtest.net"]
    preferred_denied = ["who.is", "iphey.com", "check-host.cc", "check-host.net"]
    denied = [item for item in preferred_denied if selector_covers(policy["domains"], item)][:3]
    additional_denied = ["yango.africa", "yandex.kz", "yandex.co.il"]
    missing = [item for item in additional_denied if not selector_covers(policy["domains"], item)]
    if len(denied) < 3:
        missing.append("three server-effective primary deny controls")
    if missing:
        raise DenylistError("Acceptance matrix содержит deny без покрытия: " + ", ".join(missing))
    return {
        "schema": "vpn-denylist-local-acceptance-plan/v1",
        "server_id": server_id,
        "status": "planned_not_run_user_selected_test_scope",
        "allowed_https": allowed,
        "denied_https": denied,
        "additional_denied_https": additional_denied,
        "requirements": [
            f"Run through every audited {server_id} VPN path after staged activation.",
            "For Method 3, repeat deny checks with fixed destination IP plus SNI so DNS is absent from the proof.",
            "Verify VPN health, control plane and cover site, then activate persistence only after all checks pass.",
        ],
    }


def shadowrocket_lines(policy: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    seen: set[str] = set()

    def add(line: str) -> None:
        if line not in seen:
            seen.add(line)
            lines.append(line)

    for item in policy["exceptions"]:
        action = item["client_policy"]
        kind = "DOMAIN" if item["type"] == "exact-domain" else "DOMAIN-SUFFIX"
        add(f"{kind},{item['value']},{action}")
    for kind, value in policy["domains"]:
        keyword = "DOMAIN" if kind == "exact-domain" else "DOMAIN-SUFFIX"
        add(f"{keyword},{value},DIRECT")
    for cidr in policy["ipv4"]:
        add(f"IP-CIDR,{cidr},DIRECT,no-resolve")
    for cidr in policy["ipv6"]:
        add(f"IP-CIDR6,{cidr},DIRECT,no-resolve")
    validate_shadowrocket_precedence(lines)
    return lines


def validate_shadowrocket_precedence(lines: list[str]) -> None:
    parsed: list[tuple[str, str, str]] = []
    final_index: int | None = None
    for line in lines:
        fields = [field.strip() for field in line.split(",")]
        if fields[0] == "FINAL":
            if len(fields) != 2 or final_index is not None:
                raise DenylistError("Shadowrocket output must contain at most one valid FINAL rule")
            final_index = len(parsed)
            parsed.append(("FINAL", "", fields[1]))
            continue
        if len(fields) < 3 or fields[0] not in {"DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR", "IP-CIDR6"}:
            raise DenylistError(f"Unsupported Shadowrocket rule in machine fragment: {line}")
        parsed.append((fields[0], fields[1].lower(), fields[2]))

    if final_index is not None and final_index != len(parsed) - 1:
        raise DenylistError("Shadowrocket FINAL must be the last effective rule")

    def covers(first: tuple[str, str, str], second: tuple[str, str, str]) -> bool:
        first_kind, first_value, _ = first
        second_kind, second_value, _ = second
        if first_kind == "DOMAIN" and second_kind == "DOMAIN":
            return first_value == second_value
        if first_kind == "DOMAIN-SUFFIX" and second_kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
            return second_value == first_value or second_value.endswith("." + first_value)
        if first_kind in {"IP-CIDR", "IP-CIDR6"} and second_kind in {"IP-CIDR", "IP-CIDR6"}:
            first_network = ipaddress.ip_network(first_value, strict=False)
            second_network = ipaddress.ip_network(second_value, strict=False)
            return first_network.version == second_network.version and second_network.subnet_of(first_network)
        return False

    for later_index, later in enumerate(parsed):
        if later[0] == "FINAL":
            continue
        for earlier in parsed[:later_index]:
            if earlier[0] == "FINAL" or (earlier[2] != later[2] and covers(earlier, later)):
                raise DenylistError(
                    "Shadowrocket first-match conflict: "
                    f"{','.join(earlier)} shadows {','.join(later)}"
                )


def dnsmasq_method1_block_lines(policy: dict[str, Any], *, include_ru: bool = False) -> list[str]:
    """Render suffix-only deny roots for a dnsmasq Method 1 include file.

    Selected-server builds keep the pre-existing .ru TLD policy topology-owned.
    A common policy candidate includes .ru so the common payload is complete.
    Exact deny selectors are rejected because dnsmasq local=/name/ is suffix-wide.
    """
    exact_denies = [value for kind, value in policy["domains"] if kind == "exact-domain"]
    if exact_denies:
        raise DenylistError(
            "Method 1 dnsmasq renderer cannot preserve exact deny semantics: "
            + ", ".join(exact_denies[:5])
        )
    exact_allows = [
        item["value"] for item in policy["exceptions"]
        if item["type"] == "exact-domain" and item["server_policy"] == "SERVER_ALLOW"
    ]
    if exact_allows:
        raise DenylistError(
            "Method 1 dnsmasq renderer cannot preserve exact allow semantics: "
            + ", ".join(exact_allows[:5])
        )
    suffix_allows = {
        item["value"] for item in policy["exceptions"]
        if item["type"] == "domain-suffix" and item["server_policy"] == "SERVER_ALLOW"
    }

    def covered_by_allow(value: str) -> bool:
        return any(value == allowed or value.endswith("." + allowed) for allowed in suffix_allows)

    return [
        f"local=/{value}/"
        for kind, value in policy["domains"]
        if kind == "domain-suffix" and (include_ru or value != "ru") and not covered_by_allow(value)
    ]


def karing_rule_set(policy: dict[str, Any], action: str) -> dict[str, Any]:
    exact: list[str] = []
    suffix: list[str] = []
    cidrs: list[str] = []
    if action == "DIRECT":
        for kind, value in policy["domains"]:
            (exact if kind == "exact-domain" else suffix).append(value)
        cidrs.extend(policy["ipv4"])
        cidrs.extend(policy["ipv6"])
    for item in policy["exceptions"]:
        if item["client_policy"] != action:
            continue
        if item["type"] == "exact-domain":
            exact.append(item["value"])
        elif item["type"] == "domain-suffix":
            suffix.append(item["value"])
        elif item["type"] in {"ipv4-cidr", "ipv6-cidr"}:
            cidrs.append(item["value"])
    rule: dict[str, Any] = {}
    if exact:
        rule["domain"] = sorted_unique(exact)
    if suffix:
        rule["domain_suffix"] = sorted_unique(suffix)
    if cidrs:
        rule["ip_cidr"] = sorted_unique(cidrs)
    return {"version": 3, "rules": [rule] if rule else []}


def write_once(path: Path, data: str) -> None:
    if path.exists():
        raise DenylistError(f"Immutable target уже существует: {path}")
    path.write_text(data, encoding="utf-8", newline="\n")


def build_release(args: argparse.Namespace, catalog: dict[str, Any], adapters: dict[str, Any]) -> int:
    errors = validate_catalog(catalog, adapters)
    if errors:
        raise DenylistError("Каталог не прошёл проверку:\n- " + "\n- ".join(errors))
    if args.server not in adapters["servers"] and args.server != COMMON_POLICY_ID:
        raise DenylistError(f"Неизвестный server id: {args.server}")
    if args.server == COMMON_POLICY_ID and not args.candidate:
        raise DenylistError("Common policy разрешено создавать только как локальный candidate; выберите сервер перед publication/apply.")
    if args.server == COMMON_POLICY_ID and args.policy_mode != "global":
        raise DenylistError("Common candidate может использовать только global policy mode; overlay требует выбранный сервер.")
    if not SEMVER_RE.fullmatch(args.release_version):
        raise DenylistError("release-version должен быть строгим semver вида MAJOR.MINOR.PATCH")
    base_root = DEFAULT_CANDIDATE_ROOT if args.candidate else DEFAULT_RELEASE_ROOT
    target = Path(args.output).resolve() if args.output else base_root / args.release_version / args.server
    try:
        target.relative_to(PROJECT_ROOT)
    except ValueError as exc:
        raise DenylistError("Release можно создавать только внутри проекта VPN Servers.") from exc
    if target.exists():
        raise DenylistError(f"Immutable release target уже существует: {target}")
    target.mkdir(parents=True)
    try:
        try:
            selection = POLICY_RESOLVER.resolve(
                None if args.server == COMMON_POLICY_ID else args.server,
                args.policy_mode,
                Path(args.overlay).resolve() if args.overlay else None,
            )
        except POLICY_RESOLVER.PolicyError as exc:
            raise DenylistError(f"Policy resolution failed: {exc}") from exc
        policy = effective_policy(
            catalog,
            args.server,
            selected_rule_ids=set(selection["selected_rule_ids"]),
            selected_allow_exception_ids=set(selection["selected_global_allow_exception_ids"]),
            overlay_meta=selection,
        )
        domain_text = "".join(f"{kind}\t{value}\n" for kind, value in policy["domains"])
        allow_text = "".join(
            f"{item['type']}\t{item['value']}\t{item['server_policy']}\t{item['client_policy']}\n"
            for item in policy["exceptions"]
        )
        write_once(target / "domains.txt", domain_text)
        write_once(target / "ipv4-cidrs.txt", "".join(f"{item}\n" for item in policy["ipv4"]))
        write_once(target / "ipv6-cidrs.txt", "".join(f"{item}\n" for item in policy["ipv6"]))
        write_once(target / "allow-exceptions.txt", allow_text)
        method1_lines = dnsmasq_method1_block_lines(policy, include_ru=args.server == COMMON_POLICY_ID)
        write_once(target / "method1-dnsmasq-blocked.conf", "\n".join(method1_lines) + "\n")
        method3_counts: dict[str, int] | None = None
        if args.include_method3:
            method3_rules, method3_counts = suricata_lines(policy)
            write_once(target / "suricata.rules", "\n".join(method3_rules) + "\n")
        write_once(target / "shadowrocket.rules", "\n".join(shadowrocket_lines(policy)) + "\n")
        write_once(target / "karing-direct.rules.json", json.dumps(karing_rule_set(policy, "DIRECT"), ensure_ascii=False, indent=2) + "\n")
        write_once(target / "karing-proxy.rules.json", json.dumps(karing_rule_set(policy, "PROXY"), ensure_ascii=False, indent=2) + "\n")
        write_once(target / "local-acceptance-plan.json", json.dumps(acceptance_plan(policy, args.server), ensure_ascii=False, indent=2) + "\n")

        output_names = [
            "domains.txt", "ipv4-cidrs.txt", "ipv6-cidrs.txt", "allow-exceptions.txt",
            "method1-dnsmasq-blocked.conf", "shadowrocket.rules", "karing-direct.rules.json", "karing-proxy.rules.json", "local-acceptance-plan.json",
        ]
        server_payload_names = ["domains.txt", "ipv4-cidrs.txt", "ipv6-cidrs.txt", "allow-exceptions.txt", "method1-dnsmasq-blocked.conf"]
        if args.include_method3:
            output_names.append("suricata.rules")
            server_payload_names.append("suricata.rules")
        hashes = {name: sha256_file(target / name) for name in output_names}
        manifest = {
            "schema": "vpn-denylist-release/v1",
            "release_version": args.release_version,
            "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "catalog_version": catalog["catalog_version"],
            "catalog_sha256": sha256_file(CATALOG_PATH),
            "catalog_schema_sha256": sha256_file(CATALOG_SCHEMA_PATH),
            "global_policy_id": selection["global_policy_id"],
            "global_policy_version": selection["global_policy_version"],
            "global_policy_sha256": selection["global_policy_sha256"],
            "policy_mode": selection["policy_mode"],
            "overlay_id": selection["overlay_id"],
            "overlay_version": selection["overlay_version"],
            "overlay_sha256": selection["overlay_sha256"],
            "effective_policy_sha256": selection["effective_policy_sha256"],
            "server_id": args.server,
            "policy_scope": "common_unbound_global" if args.server == COMMON_POLICY_ID else "selected_server_effective",
            "status": "generated_local_candidate_not_published_not_deployed" if args.candidate else "generated_immutable_not_deployed",
            "sources": catalog["sources"],
            "renderer_versions": {"denylistctl": __version__, "suricata": "typed-domain-v2" if args.include_method3 else None},
            "file_sha256": hashes,
            "effective_rule_counts": {
                "source_domains": policy["source_domain_count"],
                "domains": len(policy["domains"]),
                "domains_suppressed_by_single_label_suffix": len(policy["suppressed_domains"]),
                "domains_suppressed_by_approved_compact_suffix": len(policy["suppressed_domains"]),
                "ipv4_cidrs": len(policy["ipv4"]),
                "ipv6_cidrs": len(policy["ipv6"]),
                "allow_exceptions": len(policy["exceptions"]),
                "method1_dnsmasq_block_roots": len(method1_lines),
                "suricata": method3_counts,
            },
            "suppressed_domains": policy["suppressed_domains"],
            "selection_summary": policy["selection_summary"],
            "effective_selection_counts": {
                "selected_rule_ids": len(selection["selected_rule_ids"]),
                "enabled_by_overlay": len(selection["enabled_by_overlay"]),
                "disabled_by_overlay": len(selection["disabled_by_overlay"]),
                "allow_exception_ids": len(selection["selected_global_allow_exception_ids"]),
                "allow_exceptions_enabled_by_overlay": len(selection.get("allow_exceptions_enabled_by_overlay", [])),
                "allow_exceptions_disabled_by_overlay": len(selection.get("allow_exceptions_disabled_by_overlay", [])),
            },
            "overlap_warnings": overlap_warnings(policy),
            "server_transfer_allowlist": server_payload_names + ["manifest.json", "SHA256SUMS"],
            "adapter_compatibility": {
                "method1_payload": "dnsmasq suffix renderer ready; common candidate includes .ru, selected-server adapter may keep it topology-owned; exact deny/allow selectors fail closed",
                "method3_payload": "native_suricata_rules_ready_for_selected_server_syntax_check; runtime adapter is not selected by a common candidate",
            },
            "warnings": [
                "Method 1 DNS does not cover cached answers, hardcoded IPs, all DoH/DoH3 paths or ECH.",
                "Method 3 does not cover ECH or traffic without observable SNI/HTTP Host; the server adapter must handle QUIC.",
                "No server-side syntax or acceptance test has run; this is a local candidate only.",
                "A common candidate is policy-only and cannot be applied until a target server is resolved; the current user command may provide that target in the same workflow.",
            ],
            "safety_invariants": catalog["safety_invariants"],
        }
        write_once(target / "manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
        sums = [f"{sha256_file(target / name)}  {name}" for name in server_payload_names + ["manifest.json"]]
        write_once(target / "SHA256SUMS", "\n".join(sums) + "\n")
    except Exception:
        # A failed draft is not a release; remove only files created in its new exact directory.
        for child in target.iterdir():
            if child.is_file():
                child.unlink()
        target.rmdir()
        raise
    print(f"Создан локальный {'candidate' if args.candidate else 'immutable release'}: {target}")
    print("Статус: не опубликован, не развёрнут; серверы не изменены.")
    return 0


def check_release(path: Path) -> dict[str, Any]:
    manifest_path = path / "manifest.json"
    sums_path = path / "SHA256SUMS"
    manifest = load_json(manifest_path)
    expected: dict[str, str] = {}
    for raw in sums_path.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        digest, name = raw.split(None, 1)
        expected[name.strip()] = digest
    failures = []
    for name, digest in expected.items():
        file_path = path / name
        if not file_path.is_file() or sha256_file(file_path) != digest:
            failures.append(name)
    if failures:
        raise DenylistError("Checksum mismatch/missing: " + ", ".join(failures))
    manifest_failures = []
    for name, digest in manifest.get("file_sha256", {}).items():
        file_path = path / name
        if not file_path.is_file() or sha256_file(file_path) != digest:
            manifest_failures.append(name)
    if manifest_failures:
        raise DenylistError("Manifest checksum mismatch/missing: " + ", ".join(manifest_failures))
    return manifest


def release_for_server(base: Path, server_id: str) -> tuple[Path, dict[str, Any]]:
    """Resolve either a version root/<server-id> or one exact server release."""
    candidate = base / server_id if (base / server_id / "manifest.json").is_file() else base
    manifest = check_release(candidate)
    if manifest.get("server_id") != server_id:
        raise DenylistError(
            f"{server_id}: release server_id={manifest.get('server_id')!r} не совпадает; "
            "для нескольких серверов передайте version root с подкаталогами <server-id>."
        )
    return candidate, manifest


def selected_servers(args: argparse.Namespace, adapters: dict[str, Any], *, allow_common: bool = False) -> list[str]:
    ids = args.servers or sorted(adapters["servers"])
    allowed_ids = set(adapters["servers"])
    if allow_common:
        allowed_ids.add(COMMON_POLICY_ID)
    unknown = sorted(set(ids) - allowed_ids)
    if unknown:
        raise DenylistError("Неизвестные server ids: " + ", ".join(unknown))
    return ids


def cmd_plan(args: argparse.Namespace, catalog: dict[str, Any], adapters: dict[str, Any]) -> int:
    rows=[]
    for server_id in selected_servers(args,adapters):
        adapter=adapters["servers"][server_id]
        try:
            selection=POLICY_RESOLVER.resolve(server_id,args.policy_mode,Path(args.overlay).resolve() if args.overlay else None)
            policy=effective_policy(catalog,server_id,selected_rule_ids=set(selection["selected_rule_ids"]),selected_allow_exception_ids=set(selection["selected_global_allow_exception_ids"]),overlay_meta=selection)
        except POLICY_RESOLVER.PolicyError as exc: raise DenylistError(f"{server_id}: policy resolution failed: {exc}") from exc
        rows.append({
          "server":server_id,"policy_mode":selection["policy_mode"],"overlay_id":selection["overlay_id"],"effective_policy_sha256":selection["effective_policy_sha256"],
          "rules":{"domains":len(policy["domains"]),"ipv4":len(policy["ipv4"]),"ipv6":len(policy["ipv6"]),"allows":len(policy["exceptions"])},
          "recorded_advisory":{"denylist_allowed":adapter.get("denylist_allowed"),"operator_hold":adapter.get("operator_hold"),"apply_ready":adapter.get("apply_ready"),"blockers":adapter.get("blockers",[])},
          "technical_preflight":"required_at_live_apply","authorization":"current_user_command","secondary_confirmation":False,"plan_only":True
        })
    print(json.dumps({"mode":"plan","changes_made":False,"servers":rows},ensure_ascii=False,indent=2)); return 0


def cmd_diff(args: argparse.Namespace, adapters: dict[str, Any]) -> int:
    release = Path(args.release).resolve()
    rows = []
    for server_id in selected_servers(args, adapters):
        server_release, manifest = release_for_server(release, server_id)
        adapter = adapters["servers"][server_id]
        observed = adapter.get("last_observed_release")
        rows.append({
            "server": server_id,
            "release_path": str(server_release),
            "release_server": manifest.get("server_id"),
            "local_release_version": manifest.get("release_version"),
            "last_observed_release": observed,
            "result": "unknown_requires_live_read_only_verify" if observed is None else ("same" if observed == manifest.get("release_version") else "different"),
            "changes_made": False,
        })
    print(json.dumps({"mode": "diff", "release": str(release), "servers": rows}, ensure_ascii=False, indent=2))
    return 0


def _ssh_overrides(args: argparse.Namespace) -> dict[str, str]:
    try:
        return DENYLIST_REMOTE.parse_target_overrides(getattr(args, "ssh_target", None))
    except DENYLIST_REMOTE.RemoteError as exc:
        raise DenylistError(str(exc)) from exc


def _remote_session(server_id: str, adapter: dict[str, Any], args: argparse.Namespace):
    try:
        return DENYLIST_REMOTE.preflight(server_id, adapter, _ssh_overrides(args))
    except DENYLIST_REMOTE.RemoteError as exc:
        raise DenylistError(f"{server_id}: technical preflight failed: {exc}") from exc


def _record_verified_state(server_id: str, manifest: dict[str, Any], remote_result: dict[str, Any]) -> None:
    desired = {
        "policy_mode": manifest.get("policy_mode", "global"),
        "global_policy_id": manifest.get("global_policy_id"),
        "global_policy_version": manifest.get("global_policy_version"),
        "global_policy_sha256": manifest.get("global_policy_sha256"),
        "overlay_id": manifest.get("overlay_id"),
        "overlay_version": manifest.get("overlay_version"),
        "overlay_sha256": manifest.get("overlay_sha256"),
        "effective_policy_sha256": manifest.get("effective_policy_sha256"),
        "target_release": manifest.get("release_version"),
    }
    observed = {
        "release_id": manifest.get("release_version"),
        "effective_policy_sha256": manifest.get("effective_policy_sha256"),
        "last_remote_verified_utc": datetime.now(timezone.utc).isoformat(),
        "verification_status": "activation_verified",
        "drift_status": "none_at_activation_verify",
        "source_evidence": [f"denylistctl remote activation post-verify (release identity/checksums/policy services) server={server_id} release={manifest.get('release_version')}; filtering acceptance not implied"]
    }
    event = {"operation_status":"success","post_verify_status":"passed","desired":desired,"observed":observed}
    tmp_dir = PROJECT_ROOT / ".tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    fd, raw = tempfile.mkstemp(prefix=f"denylist-state-{server_id}-", suffix=".json", dir=tmp_dir)
    os.close(fd)
    event_path = Path(raw)
    try:
        event_path.write_text(json.dumps(event, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
        cp = subprocess.run([sys.executable, str(PROJECT_ROOT/"scripts"/"record_denylist_state.py"), "--server", server_id, "--event-json", str(event_path), "--machine-commit-token", "WRITE-VERIFIED-STATE"], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if cp.returncode:
            raise DenylistError(f"{server_id}: remote apply passed but machine-state write failed: {(cp.stderr or cp.stdout).strip()}")
    finally:
        event_path.unlink(missing_ok=True)


def cmd_apply(args: argparse.Namespace, adapters: dict[str, Any]) -> int:
    release = Path(args.release).resolve()
    ids = selected_servers(args, adapters)
    installer = PROJECT_ROOT / "scripts" / "denylist-server" / "install-denylist-methods.sh"
    updater = PROJECT_ROOT / "scripts" / "denylist-server" / "apply-denylist-release.sh"
    results=[]
    resolved=[]
    versions=set()
    for server_id in ids:
        server_release, manifest = release_for_server(release, server_id)
        versions.add(manifest.get("release_version"))
        resolved.append((server_id, server_release, manifest))
    if len(versions)>1:
        raise DenylistError(f"Selected releases have different versions: {sorted(versions)}")
    # Preflight every selected target before mutating any server. This avoids
    # preventable partial fleet rollouts caused by a later SSH/identity/sudo failure.
    sessions={}
    for server_id, _server_release, _manifest in resolved:
        sessions[server_id]=_remote_session(server_id, adapters["servers"][server_id], args)
    for server_id, server_release, manifest in resolved:
        session=sessions[server_id]
        try:
            result=DENYLIST_REMOTE.install_and_apply(session, server_release, manifest, installer, updater)
        except DENYLIST_REMOTE.RemoteError as exc:
            raise DenylistError(f"{server_id}: remote apply failed: {exc}") from exc
        _record_verified_state(server_id, manifest, result)
        results.append({
            "server":server_id,"release":manifest.get("release_version"),"status":"applied_activation_verified",
            "policy_mode":manifest.get("policy_mode"),"overlay_id":manifest.get("overlay_id"),
            "effective_policy_sha256":manifest.get("effective_policy_sha256"),"backup":result.get("backup")
        })
    print(json.dumps({"mode":"apply","authority":"current_user_command","secondary_confirmation":False,"servers":results},ensure_ascii=False,indent=2))
    return 0


def cmd_verify(args: argparse.Namespace, adapters: dict[str, Any]) -> int:
    release=Path(args.release).resolve(); checked=[]
    for server_id in selected_servers(args,adapters):
        server_release,manifest=release_for_server(release,server_id)
        session=_remote_session(server_id,adapters["servers"][server_id],args)
        try: info=DENYLIST_REMOTE.verify(session,server_release,manifest)
        except DENYLIST_REMOTE.RemoteError as exc: raise DenylistError(f"{server_id}: remote verify failed: {exc}") from exc
        checked.append({"server":server_id,"release":manifest.get("release_version"),"status":info["status"],"effective_policy_sha256":manifest.get("effective_policy_sha256")})
    print(json.dumps({"mode":"verify","local_checksums":"passed","remote_verify":"passed","servers":checked,"changes_made":False},ensure_ascii=False,indent=2)); return 0


def cmd_rollback(args: argparse.Namespace, adapters: dict[str, Any]) -> int:
    ids=selected_servers(args,adapters)
    if len(ids)!=1: raise DenylistError("Rollback requires exactly one --servers target so one exact snapshot cannot be applied to multiple servers")
    sid=ids[0]; session=_remote_session(sid,adapters["servers"][sid],args)
    try: result=DENYLIST_REMOTE.rollback_snapshot(session,args.snapshot)
    except DENYLIST_REMOTE.RemoteError as exc: raise DenylistError(f"{sid}: rollback failed: {exc}") from exc
    print(json.dumps({"mode":"rollback","authority":"current_user_command","secondary_confirmation":False,"result":result},ensure_ascii=False,indent=2)); return 0


def _next_patch(version: str) -> str:
    if not SEMVER_RE.fullmatch(version):
        raise DenylistError(f"invalid current semver: {version}")
    major, minor, patch = (int(x) for x in version.split("."))
    return f"{major}.{minor}.{patch+1}"


def cmd_exceptions(args: argparse.Namespace, catalog: dict[str, Any]) -> int:
    items=catalog["global_allow_exceptions"]
    if args.exceptions_command=="list":
        print(json.dumps(items,ensure_ascii=False,indent=2)); return 0
    item=next((entry for entry in items if entry["id"]==args.id),None)
    if item is None: raise DenylistError(f"Исключение не найдено: {args.id}")
    desired=args.enabled=="true"
    if item["enabled"]==desired: raise DenylistError("Состояние уже установлено; версия не изменена.")
    if not SEMVER_RE.fullmatch(args.new_version): raise DenylistError("--new-version must be strict semver")
    global_policy=load_json(GLOBAL_POLICY_PATH)
    new_policy_version=args.new_policy_version or _next_patch(str(global_policy.get("policy_version","")))
    if not SEMVER_RE.fullmatch(new_policy_version): raise DenylistError("--new-policy-version must be strict semver")
    original_catalog=CATALOG_PATH.read_bytes(); original_global=GLOBAL_POLICY_PATH.read_bytes()
    item["enabled"]=desired
    now=datetime.now().astimezone().isoformat(timespec="seconds")
    catalog["catalog_version"]=args.new_version; catalog["updated_at"]=now
    catalog.setdefault("change_history",[]).append({"updated_at":now,"version":args.new_version,"status":"catalog_changed_release_not_published","change":f"Исключение {args.id} установлено enabled={str(desired).lower()} по текущей команде пользователя; release и серверы не изменялись."})
    global_policy["catalog_version"]=args.new_version; global_policy["policy_version"]=new_policy_version
    global_policy["updated_at"]=now
    global_policy["operator_command_authority"]="current explicit user command; no secondary confirmation"
    ctmp=CATALOG_PATH.with_suffix(".json.tmp"); gtmp=GLOBAL_POLICY_PATH.with_suffix(".json.tmp")
    try:
        ctmp.write_text(json.dumps(catalog,ensure_ascii=False,indent=2)+"\n",encoding="utf-8",newline="\n")
        gtmp.write_text(json.dumps(global_policy,ensure_ascii=False,indent=2)+"\n",encoding="utf-8",newline="\n")
        # Parse both new authorities before replacement.
        json.loads(ctmp.read_text(encoding="utf-8")); json.loads(gtmp.read_text(encoding="utf-8"))
        os.replace(ctmp,CATALOG_PATH); os.replace(gtmp,GLOBAL_POLICY_PATH)
    except Exception:
        CATALOG_PATH.write_bytes(original_catalog); GLOBAL_POLICY_PATH.write_bytes(original_global)
        ctmp.unlink(missing_ok=True); gtmp.unlink(missing_ok=True)
        raise
    print(json.dumps({"status":"written","id":args.id,"enabled":desired,"catalog_version":args.new_version,"global_policy_version":new_policy_version,"secondary_confirmation":False},ensure_ascii=False,indent=2)); return 0


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description="VPN Servers centralized denylist controller")
    sub = root.add_subparsers(dest="command", required=True)
    sub.add_parser("validate", help="Проверить каталог и адаптеры без изменений")

    build = sub.add_parser("build", help="Создать новый immutable release локально")
    build.add_argument("--release-version", required=True)
    build.add_argument("--server", required=True)
    build.add_argument("--output")
    build.add_argument("--candidate", action="store_true", help="Создать локальный непубликуемый кандидат")
    build.add_argument("--include-method3", action="store_true", help="Добавить native Suricata Method 3 rules")
    build.add_argument("--policy-mode", choices=("global", "server-overlay"), default="global", help="Global baseline or one validated server overlay")
    build.add_argument("--overlay", help="Explicit overlay JSON path; valid only with --policy-mode server-overlay")

    plan = sub.add_parser("plan", help="Показать план и blockers без изменений")
    plan.add_argument("--servers", nargs="+")
    plan.add_argument("--policy-mode", choices=("global", "server-overlay"), default="global")
    plan.add_argument("--overlay", help="Explicit overlay JSON path; use only for one selected server")

    diff = sub.add_parser("diff", help="Сравнить локальный release с документированным состоянием")
    diff.add_argument("--release", required=True)
    diff.add_argument("--servers", nargs="+")

    apply = sub.add_parser("apply", help="Применить к указанным серверам по текущей команде пользователя; без повторного подтверждения")
    apply.add_argument("--release", required=True)
    apply.add_argument("--servers", nargs="+", required=True)
    apply.add_argument("--ssh-target", action="append", help="Optional server_id=ssh_target override; current server adapter is default")

    verify = sub.add_parser("verify", help="Проверить release и доступные read-only состояния")
    verify.add_argument("--release", required=True)
    verify.add_argument("--servers", nargs="+", required=True)
    verify.add_argument("--ssh-target", action="append", help="Optional server_id=ssh_target override")

    rollback = sub.add_parser("rollback", help="Откатить выбранные серверы к snapshot")
    rollback.add_argument("--servers", nargs="+", required=True)
    rollback.add_argument("--snapshot", required=True)
    rollback.add_argument("--ssh-target", action="append", help="Optional server_id=ssh_target override")

    exceptions = sub.add_parser("exceptions", help="Просмотреть/изменить глобальные исключения")
    exception_sub = exceptions.add_subparsers(dest="exceptions_command", required=True)
    exception_sub.add_parser("list")
    exception_set = exception_sub.add_parser("set")
    exception_set.add_argument("--id", required=True)
    exception_set.add_argument("--enabled", choices=("true", "false"), required=True)
    exception_set.add_argument("--new-version", required=True)
    exception_set.add_argument("--new-policy-version", help="Optional explicit global policy semver; default deterministically increments patch")
    return root


def main() -> int:
    args = parser().parse_args()
    catalog = load_json(CATALOG_PATH)
    adapters = load_json(ADAPTERS_PATH)
    if args.command == "validate":
        errors = validate_catalog(catalog, adapters)
        try:
            POLICY_RESOLVER.resolve(None, "global", None)
        except POLICY_RESOLVER.PolicyError as exc:
            errors.append(f"global policy resolution: {exc}")
        if errors:
            raise DenylistError("Validation failed:\n- " + "\n- ".join(errors))
        print(f"OK: catalog {catalog['catalog_version']}; global policy valid; adapters {adapters['registry_version']}; серверы не изменены.")
        return 0
    if args.command == "build":
        return build_release(args, catalog, adapters)
    if args.command == "plan":
        return cmd_plan(args, catalog, adapters)
    if args.command == "diff":
        return cmd_diff(args, adapters)
    if args.command == "apply":
        return cmd_apply(args, adapters)
    if args.command == "verify":
        return cmd_verify(args, adapters)
    if args.command == "rollback":
        return cmd_rollback(args, adapters)
    if args.command == "exceptions":
        return cmd_exceptions(args, catalog)
    raise DenylistError("Неизвестная команда")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except DenylistError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
