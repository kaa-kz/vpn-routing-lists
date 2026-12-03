#!/usr/bin/env python3
"""Configured owned STUN transaction runtime. Never installs itself.

LinuxBackend is restricted to fixed root-owned locations and fixed commands.
Runtime accepts an injected backend for offline crash/race qualification.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import uuid

VERSION = "0.3.0"
STATE_ROOT = Path("/var/lib/vpn-stun-endpoints")
INSTALLED_SCRIPT = "/usr/local/libexec/vpn-stun-endpoints/stun_runtime.py"
PYTHON = "/usr/bin/python3"
TABLE = "inet vpn_stun_endpoints"
DELETE = "delete table inet vpn_stun_endpoints\n"
MAX_BYTES = 1024 * 1024
BASE_FILES = {"initial.nft", "rollback-initial.nft", "check-initial-roundtrip.nft"}
UPDATE_FILES = {"update.nft", "rollback-update.nft", "check-update-roundtrip.nft"}


def adapter_config(value=None):
    # Default is an offline convenience only; Linux always requires a pinned file.
    if value is None:
        directory = Path(__file__).resolve().parents[1] / "data/denylist/stun-endpoints/runtime"
        selector = json.loads((directory / "offline-default.json").read_text())
        path = (directory / selector["policy"]).resolve()
        need(path.is_relative_to(directory.parent.resolve()), "offline fixture escaped data directory")
        value = json.loads(path.read_text())
    result = copy.deepcopy(value)
    need(re.fullmatch(r"[a-z][a-z0-9_-]{0,62}", result.get("server_id", "")), "invalid server identity")
    need(re.fullmatch(r"[a-z][a-z0-9_]{0,62}", result.get("table", "")), "invalid owned table")
    interfaces = result.get("forward_interfaces", [result.get("bridge")])
    need(isinstance(interfaces, list) and 0 <= len(interfaces) <= 16 and len(set(interfaces)) == len(interfaces), "invalid forward interfaces")
    need(all(isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", x) for x in interfaces), "invalid interface literal")
    result["forward_interfaces"] = sorted(interfaces)
    need(result.get("hook_priority", 5) == 5, "unqualified hook priority")
    result["public_addresses"] = [str(ipaddress.ip_address(x)) for x in result["public_addresses"]]
    result["excluded_cidrs"] = [str(ipaddress.ip_network(x)) for x in result["excluded_cidrs"]]
    result["allowed_ports"] = result.get("allowed_ports", [3478, 19302])
    need(all(type(x) is int and 1 <= x <= 65535 for x in result["allowed_ports"]), "invalid allowed ports")
    result["stale_grace_seconds"] = result.get("stale_grace_seconds", 0)
    need(type(result["stale_grace_seconds"]) is int and 0 <= result["stale_grace_seconds"] <= 30, "stale grace must be 0..30 seconds")
    return result


class Rejected(ValueError):
    pass


def need(condition, reason):
    if not condition:
        raise Rejected(reason)


def sha(raw):
    return hashlib.sha256(raw if isinstance(raw, bytes) else raw.encode()).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def valid_generation(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def number(value):
    return type(value) in (int, float) and math.isfinite(value)


def systemd_duration(value):
    parts = re.findall(r"([0-9]+(?:\.[0-9]+)?)(us|ms|min|s|h|d|w)", value)
    need(parts and " ".join(a+b for a,b in parts) == " ".join(value.split()), "unknown systemd duration formatter")
    units = {"us": 1e-6, "ms": .001, "s": 1, "min": 60, "h": 3600, "d": 86400, "w": 604800}
    return sum(float(a)*units[b] for a,b in parts)


def normalize(text):
    need(isinstance(text, str) and len(text.encode()) <= MAX_BYTES, "nft text size/type")
    need(not any(x in text for x in ("#", "\\", "$")), "unsupported nft syntax")
    text = re.sub(r"0x[0-9a-fA-F]+", lambda m: hex(int(m[0], 16)), text)
    text = re.sub(r"\bct direction 0\b", "ct direction original", text)
    text = re.sub(r"\bmeta l4proto (?:udp|17)\s+", "", text)
    return " ".join(text.replace(";", " ").split())


def policy_text(entries, adapter=None):
    config = adapter_config(adapter)
    lines = ["table inet " + config["table"] + " {"]
    for family in (4, 6):
        values = sorted((x for x in entries if x[0] == family), key=lambda x: (int(ipaddress.ip_address(x[1])), x[2]))
        elements = ", ".join(f"{address} . {port}" for _, address, port in values)
        lines += [f"  set deny{family} {{", f"    type ipv{family}_addr . inet_service", f"    elements = {{ {elements} }}", "  }"]
    for hook in (["output", "forward"] if config["forward_interfaces"] else ["output"]):
        lines += [f"  chain {hook}_enforce {{", f"    type filter hook {hook} priority 5; policy accept;"]
        scopes = [f'iifname "{name}" ' for name in config["forward_interfaces"]] if hook == "forward" else [""]
        for scope in scopes:
          for family, keyword in ((4, "ip"), (6, "ip6")):
            lines.append(f"    ct direction original {scope}{keyword} daddr . udp dport @deny{family} @th,64,16 0x1 @th,96,32 0x2112a442 counter drop")
        lines.append("  }")
    return "\n".join(lines + ["}", ""])


def parse_policy(text, adapter=None):
    """Strict grammar for the qualified generated table and native nft -s form.

    Only whitespace/semicolons, hexadecimal padding, ct direction 0 and the
    redundant UDP meta guard differ. Set order is semantic; rule order is fixed.
    """
    config = adapter_config(adapter)
    normalized = normalize(text)
    entries, bodies = [], []
    for family in (4, 6):
        pattern = rf"set deny{family} \{{ type ipv{family}_addr \. inet_service elements = \{{ ([^{{}}]*) \}} \}}"
        matches = list(re.finditer(pattern, normalized))
        need(len(matches) == 1, "unexpected/missing owned set grammar")
        body = matches[0].group(1).strip()
        need(body, "empty owned set")
        values = []
        for item in body.split(","):
            match = re.fullmatch(r"\s*([^\s]+) \. ([0-9]+)\s*", item)
            need(match is not None, "invalid tuple literal")
            address, port = ipaddress.ip_address(match[1]), int(match[2])
            need(address.version == family and port in config["allowed_ports"], "endpoint family/port scope")
            need(address.is_global and not address.is_multicast and not address.is_reserved and not getattr(address, "is_site_local", False), "non-public endpoint")
            need(str(address) not in config["public_addresses"] and not any(address in ipaddress.ip_network(cidr) for cidr in config["excluded_cidrs"]), "server control-plane address")
            values.append((family, str(address), port))
        need(len(values) <= 32 and len(set(values)) == len(values), "duplicate/oversize owned set")
        entries.extend(values); bodies.append((matches[0].group(0), family))
    # Replace set bodies with their canonical order; every other token must match.
    canonical = normalize(policy_text(entries, config))
    for old, family in bodies:
        replacement = re.search(rf"set deny{family} \{{ type ipv{family}_addr \. inet_service elements = \{{ [^{{}}]* \}} \}}", canonical)[0]
        normalized = normalized.replace(old, replacement, 1)
    need(normalized == canonical, "unqualified nft table/rule syntax")
    return sorted(entries, key=lambda x: (x[0], int(ipaddress.ip_address(x[1])), x[2]))


def fingerprint(text, adapter=None):
    config = adapter_config(adapter)
    return sha(encode({"entries": parse_policy(text, config), "table": config["table"], "interfaces": config["forward_interfaces"], "priority": 5}))


def enforcement_deadline(deadline, age_deadline, config):
    need(number(deadline) and number(age_deadline) and age_deadline >= deadline, "invalid evidence age deadline")
    result = min(deadline + config["stale_grace_seconds"], age_deadline)
    lease = config.get("qualification_expires_at")
    if lease is not None:
        need(number(lease), "invalid qualification deadline")
        result = min(result, lease)
    return result


def validate_bundle(files, contract_hash, now, adapter=None):
    config = adapter_config(adapter)
    table = "inet " + config["table"]
    delete = "delete table " + table + "\n"
    need(valid_hash(contract_hash), "invalid pinned contract hash")
    need(isinstance(files, dict) and all(isinstance(v, bytes) and len(v) <= MAX_BYTES for v in files.values()), "bundle bytes/size")
    raw = files.get("activation-contract.json")
    need(raw is not None and sha(raw) == contract_hash, "pinned contract hash mismatch")
    contract = json.loads(raw)
    need(contract.get("schema") == "vpn-stun-transaction-bundle/v1" and contract.get("server_id") == config["server_id"] and contract.get("table") == table, "bundle identity/schema")
    need(contract.get("stage") == "offline_prepared" and contract.get("deployable") is False and contract.get("applied") is False, "bundle preparation status")
    hashes = contract.get("file_sha256", {})
    update = bool(contract.get("previous_manifest_sha256"))
    expected = BASE_FILES | (UPDATE_FILES if update else set())
    need(set(hashes) == expected and set(files) == expected | {"activation-contract.json", "SHA256SUMS"}, "bundle file set")
    for name in expected:
        need(valid_hash(hashes[name]) and sha(files[name]) == hashes[name], "bundle payload hash mismatch")
    sums = "".join(f"{sha(files[name])}  {name}\n" for name in sorted(expected | {"activation-contract.json"})).encode()
    need(files["SHA256SUMS"] == sums, "bundle checksum manifest mismatch")
    deadline = contract.get("current_deadline_epoch")
    need(number(deadline) and now < deadline, "bundle current evidence expired")
    age = contract.get("current_evidence_age_deadline_epoch", deadline)
    enforced = contract.get("current_enforcement_deadline_epoch", deadline)
    need(enforced == enforcement_deadline(deadline, age, config) and now < enforced, "current enforcement deadline invalid/expired")
    if config["stale_grace_seconds"]:
        need("current_enforcement_deadline_epoch" in contract and "current_evidence_age_deadline_epoch" in contract, "explicit grace evidence contract required")
    need(valid_hash(contract.get("current_manifest_sha256")), "current manifest hash")
    policy = files["initial.nft"].decode("ascii")
    identity = fingerprint(policy, config)
    need(files["rollback-initial.nft"] == delete.encode() and files["check-initial-roundtrip.nft"] == files["initial.nft"] + delete.encode(), "initial transaction grammar")
    prior = None
    if update:
        prior_deadline = contract.get("previous_deadline_epoch")
        prior_age = contract.get("previous_evidence_age_deadline_epoch", prior_deadline)
        prior_enforced = contract.get("previous_enforcement_deadline_epoch", prior_deadline)
        need(number(prior_deadline) and prior_enforced == enforcement_deadline(prior_deadline, prior_age, config) and now < prior_enforced and valid_hash(contract["previous_manifest_sha256"]), "previous evidence expired/invalid")
        need(files["update.nft"] == delete.encode() + files["initial.nft"], "update scope")
        prior_raw = files["rollback-update.nft"]
        need(prior_raw.startswith(delete.encode()), "rollback update scope")
        prior_policy = prior_raw[len(delete):].decode("ascii")
        prior_fingerprint = fingerprint(prior_policy, config)
        expected_roundtrip = prior_policy.encode() + delete.encode() + policy.encode() + delete.encode() + prior_policy.encode() + delete.encode()
        need(files["check-update-roundtrip.nft"] == expected_roundtrip, "roundtrip scope")
        prior = {"fingerprint": prior_fingerprint, "deadline": prior_deadline, "age_deadline": prior_age, "enforcement_deadline": prior_enforced, "manifest_hash": contract["previous_manifest_sha256"]}
    need(contract.get("apply_and_rollback_deadline_epoch") == min(deadline, enforced, prior["enforcement_deadline"] if prior else enforced), "bundle transaction deadline")
    return {"contract_hash": contract_hash, "manifest_hash": contract["current_manifest_sha256"], "deadline": deadline, "age_deadline": age, "enforcement_deadline": enforced, "policy": policy, "fingerprint": identity, "prior": prior}


def empty_state(adapter=None):
    config = adapter_config(adapter)
    return {"schema": "vpn-stun-runtime-state/v1", "server_id": config["server_id"], "table": "inet " + config["table"], "committed": None, "pending": None, "status": "inactive_stun_gap"}


def marker_for(record, adapter=None):
    config = adapter_config(adapter)
    return {"schema": "vpn-stun-ownership/v1", "server_id": config["server_id"], "table": "inet " + config["table"], "generation": record["generation"], "fingerprint": record["fingerprint"]}


class Runtime:
    """Every public operation is serialized. All mutations use backend.nft_apply."""
    def __init__(self, backend, adapter=None):
        self.b = backend
        self.config = adapter_config(adapter or getattr(backend, "config", None))
        self.table = "inet " + self.config["table"]
        self.delete = "delete table " + self.table + "\n"

    def fingerprint(self, text): return fingerprint(text, self.config)
    def marker(self, record): return marker_for(record, self.config)

    def clock_anchor(self):
        return self.b.clock_snapshot() if hasattr(self.b, "clock_snapshot") else None

    def fresh(self, record):
        return self.time_valid(record, record["deadline"] if record else 0)

    def guarded(self, record):
        return self.time_valid(record, record.get("enforcement_deadline", record["deadline"]) if record else 0)

    def expiry_at(self, record):
        # Hard stop is armed BEFORE commit. It must not depend on a later
        # freshness-transition callback surviving long enough to arm it.
        return record.get("enforcement_deadline", record["deadline"])

    def time_valid(self, record, limit):
        if record is None or self.b.now() >= limit:
            return False
        if hasattr(self.b, "clock_snapshot"):
            anchor = record.get("clock_anchor")
            current = self.b.clock_snapshot()
            if not isinstance(anchor, dict) or not isinstance(current, dict):
                return False
            if any(not number(item.get(key)) for item in (anchor, current) for key in ("wall", "monotonic")):
                return False
            if not isinstance(anchor.get("boot_id"), str) or not anchor["boot_id"] or anchor.get("boot_id") != current.get("boot_id"):
                return False
            elapsed = current["monotonic"] - anchor["monotonic"]
            if elapsed < 0 or abs((current["wall"] - anchor["wall"]) - elapsed) > 2:
                return False
            if elapsed >= limit - anchor["wall"]:
                return False
        return True

    def state(self):
        state = self.b.read_state()
        if state is None: state = empty_state(self.config)
        need(isinstance(state, dict), "runtime state must be an object")
        need(state.get("schema") == "vpn-stun-runtime-state/v1" and state.get("server_id") == self.config["server_id"] and state.get("table") == self.table, "runtime state identity")
        need(state.get("committed") is None or isinstance(state["committed"], dict), "committed record must be an object")
        need(state.get("pending") is None or isinstance(state["pending"], dict), "pending record must be an object")
        records = [state.get("committed")]
        if state.get("pending"):
            pending = state["pending"]
            need(pending.get("phase") in {"prepared", "applied"} and valid_generation(pending.get("generation")), "pending phase/generation")
            need(isinstance(pending.get("new"), dict) and (pending.get("prior") is None or isinstance(pending["prior"], dict)) and number(pending.get("rollback_at")), "pending transaction fields")
            records.extend([pending["new"], pending.get("prior")])
            need(pending["new"]["generation"] == pending["generation"], "pending identity mismatch")
        for record in records:
            if record:
                need(isinstance(record, dict), "state record must be an object")
                need(valid_generation(record.get("generation")) and number(record.get("deadline")) and valid_hash(record.get("manifest_hash")), "state record fields")
                need(record.get("enforcement_deadline", record["deadline"]) == enforcement_deadline(record["deadline"], record.get("age_deadline", record["deadline"]), self.config), "state enforcement bound mismatch")
                need(self.fingerprint(record["policy"]) == record.get("fingerprint"), "stored policy fingerprint mismatch")
                if record.get("snapshot"):
                    need(self.fingerprint(record["snapshot"]) == record["fingerprint"], "stored exact snapshot mismatch")
        return state

    def owned_live(self, state):
        live = self.b.live_table()
        actual = self.fingerprint(live) if live is not None else None
        marker = self.b.read_marker()
        pending, committed = state.get("pending"), state.get("committed")
        if pending:
            new, prior = pending["new"], pending.get("prior")
            permitted = [self.marker(new)] + ([self.marker(prior)] if prior else [])
            need(marker in permitted or marker is None and live is None, "pending ownership marker mismatch")
            need(actual in {None, new["fingerprint"], prior["fingerprint"] if prior else None}, "live table drift during pending transaction")
            if actual == new["fingerprint"] and (not prior or actual != prior["fingerprint"]):
                need(marker == self.marker(new), "new live table lacks generation ownership")
        elif committed:
            need(marker == self.marker(committed) or marker is None and live is None, "committed ownership marker mismatch")
            need(actual in {None, committed["fingerprint"]}, "committed live table drift")
        else:
            need(live is None and marker is None, "unowned table/marker; refusing adoption")
        return live, actual

    def check(self, files, contract_hash):
        with self.b.locked():
            if hasattr(self.b, "preflight_readonly"):
                self.b.preflight_readonly()
            else:
                self.b.preflight()
            bundle = validate_bundle(files, contract_hash, self.b.now(), self.config)
            state = self.state()
            need(state["pending"] is None, "transaction already pending")
            live, actual = self.owned_live(state)
            payload = self.prepare_payload(bundle, state, live, actual)
            self.b.nft_check(payload)
            return {"status": "checked_not_applied", "fingerprint": bundle["fingerprint"], "deadline": bundle["deadline"]}

    def prepare_payload(self, bundle, state, live, actual):
        committed = state["committed"]
        if live is None:
            need(committed is None and bundle["prior"] is None, "initial install requires absent ownership and no previous bundle")
            return bundle["policy"]
        need(committed is not None and bundle["prior"] is not None, "update requires exact committed ownership and previous bundle")
        need(self.guarded(committed), "existing committed evidence expired or clock changed")
        for key in ("fingerprint", "manifest_hash", "deadline", "age_deadline", "enforcement_deadline"):
            need(bundle["prior"][key] == committed.get(key, committed["deadline"]), "update does not match previous committed state")
        need(actual == committed["fingerprint"], "update live ownership mismatch")
        return self.delete + bundle["policy"]

    def apply(self, files, contract_hash, rollback_seconds=120):
        need(type(rollback_seconds) is int and 10 <= rollback_seconds <= 600, "rollback window must be 10..600 seconds")
        with self.b.locked():
            transaction_anchor = self.clock_anchor()
            self.b.preflight()
            bundle = validate_bundle(files, contract_hash, self.b.now(), self.config)
            state = self.state()
            need(state["pending"] is None, "transaction already pending")
            live, actual = self.owned_live(state)
            payload = self.prepare_payload(bundle, state, live, actual)
            self.b.nft_check(payload)
            generation = self.b.new_generation()
            need(valid_generation(generation), "invalid generated token")
            prior = copy.deepcopy(state["committed"])
            if prior:
                prior["snapshot"] = live
            record = {k: bundle[k] for k in ("contract_hash", "manifest_hash", "deadline", "age_deadline", "enforcement_deadline", "policy", "fingerprint")}
            record["generation"] = generation
            record["clock_anchor"] = transaction_anchor
            state["pending"] = {"generation": generation, "new": record, "prior": prior, "phase": "prepared", "rollback_at": min(self.b.now() + rollback_seconds, bundle["deadline"], bundle["enforcement_deadline"])}
            state["status"] = "pending_not_accepted"
            self.b.write_state(state)  # Durable BEFORE any timer or nft apply.
            try:
                self.b.write_marker(self.marker(record))
                self.b.arm_timer("rollback", generation, state["pending"]["rollback_at"])
                need(self.b.timer_active("rollback", generation), "rollback timer not active")
                need(self.fresh(record) and self.guarded(record) and self.b.now() < state["pending"]["rollback_at"], "deadline elapsed or clock changed before apply")
                self.owned_live(state)  # Detect drift after checks/timer setup.
                self.b.nft_apply(payload)  # Exactly one atomic nft -f batch.
                _, actual = self.owned_live(state)
                need(actual == bundle["fingerprint"], "post-apply live verification failed")
                need(self.fresh(record) and self.guarded(record) and self.b.now() < state["pending"]["rollback_at"], "deadline elapsed or clock changed during apply")
                state["pending"]["phase"] = "applied"
                self.b.write_state(state)
                return {"status": "pending_traffic_acceptance", "generation": generation, "rollback_at": state["pending"]["rollback_at"]}
            except Exception as exc:
                try:
                    recovery = self._rollback(self.state(), generation)
                except Exception as recovery_error:
                    raise Rejected(f"apply failed; recovery blocked: {recovery_error}") from exc
                raise Rejected("apply failed; verified recovery: " + recovery["status"]) from exc

    def commit(self, generation, acceptance_ref):
        need(valid_generation(generation) and valid_hash(acceptance_ref), "generation and traffic-acceptance evidence SHA256 required")
        with self.b.locked():
            state = self.state(); pending = state["pending"]
            need(pending is not None and pending["generation"] == generation and pending["phase"] == "applied", "commit generation/phase mismatch")
            need(self.fresh(pending["new"]) and self.guarded(pending["new"]) and self.b.now() < pending["rollback_at"], "commit deadline expired")
            _, actual = self.owned_live(state)
            need(actual == pending["new"]["fingerprint"], "commit live verification failed")
            try:
                self.b.arm_timer("expire", generation, self.expiry_at(pending["new"]))
                need(self.b.timer_active("expire", generation), "expiry timer not active")
            except Exception:
                if not self.b.timer_active("rollback", generation):
                    self._rollback(state, generation)
                raise Rejected("commit expiry guard failed; pending rollback or verified recovery retained")
            need(self.fresh(pending["new"]) and self.guarded(pending["new"]) and self.b.now() < pending["rollback_at"], "deadline elapsed while arming expiry")
            previous_committed = state["committed"]
            record = copy.deepcopy(pending["new"]); record["acceptance_ref"] = acceptance_ref
            state.update(committed=record, pending=None, status="committed_fresh")
            self.b.write_state(state)
            self.b.disarm_timer("rollback", generation)  # Late callback is now a no-op.
            if previous_committed:
                self.b.disarm_timer("expire", previous_committed["generation"])
            return {"status": "committed_fresh", "generation": generation, "deadline": record["deadline"]}

    def renew(self, files, contract_hash, acceptance_ref):
        """Refresh independently proven evidence without any nft mutation.

        A durable pending transaction and rollback guard protect both crash
        boundaries. The old expiry is retained until the new commit is durable.
        """
        need(valid_hash(acceptance_ref), "renewal acceptance evidence SHA256 required")
        with self.b.locked():
            self.b.preflight()
            bundle = validate_bundle(files, contract_hash, self.b.now(), self.config)
            state = self.state()
            need(state["pending"] is None and self.guarded(state["committed"]), "renew requires guarded committed ownership")
            live, actual = self.owned_live(state)
            self.prepare_payload(bundle, state, live, actual)
            prior = copy.deepcopy(state["committed"])
            need(bundle["fingerprint"] == prior["fingerprint"] == actual, "renew may not change policy")
            generation = self.b.new_generation()
            record = {k: bundle[k] for k in ("contract_hash", "manifest_hash", "deadline", "age_deadline", "enforcement_deadline", "policy", "fingerprint")}
            record.update(generation=generation, clock_anchor=self.clock_anchor(), acceptance_ref=acceptance_ref)
            rollback_at = min(self.b.now() + 30, prior.get("enforcement_deadline", prior["deadline"]), record["deadline"], record["enforcement_deadline"])
            state.update(pending={"generation": generation, "new": record, "prior": prior, "phase": "prepared", "rollback_at": rollback_at}, status="pending_renewal")
            self.b.write_state(state)
            try:
                self.b.arm_timer("rollback", generation, rollback_at)
                need(self.b.timer_active("rollback", generation), "renew rollback guard missing")
                self.b.arm_timer("expire", generation, self.expiry_at(record))
                need(self.b.timer_active("expire", generation), "renew expiry guard missing")
                need(self.guarded(prior) and self.fresh(record) and self.guarded(record) and self.b.now() < rollback_at, "renew deadline elapsed")
                self.owned_live(state)
                self.b.write_marker(self.marker(record))
                state.update(committed=record, pending=None, status="committed_fresh")
                self.b.write_state(state)
                self.b.disarm_timer("rollback", generation)
                self.b.disarm_timer("expire", prior["generation"])
                return {"status": "renewed_without_firewall_mutation", "generation": generation, "deadline": record["deadline"]}
            except Exception:
                self._rollback(self.state(), generation)
                raise

    def rollback(self, generation):
        need(valid_generation(generation), "invalid rollback generation")
        with self.b.locked():
            state, recovery = self.recovery_state(generation)
            return recovery if recovery else self._rollback(state, generation)

    def _rollback(self, state, generation):
        pending = state["pending"]
        if pending is None or pending["generation"] != generation:
            self.b.disarm_timer("rollback", generation)
            return {"status": "noop_stale_generation"}
        live, actual = self.owned_live(state)
        prior = pending.get("prior")
        fresh = self.guarded(prior)
        restore_guard_failed = False
        if fresh:
            try:
                self.b.arm_timer("expire", prior["generation"], self.expiry_at(prior))
                need(self.b.timer_active("expire", prior["generation"]), "previous expiry timer unavailable")
                fresh = self.guarded(prior)
            except Exception:
                # The rollback callback may already be consumed. Never leave the
                # new pending table indefinitely or restore an unguarded prior.
                restore_guard_failed = True
                fresh = False
        if fresh:
            if actual != prior["fingerprint"]:
                payload = (self.delete if live is not None else "") + prior.get("snapshot", prior["policy"])
                try:
                    self.b.nft_check(payload)
                    if self.guarded(prior):
                        self.b.nft_apply(payload)
                        restored = self.b.live_table()
                        need(restored is not None and self.fingerprint(restored) == prior["fingerprint"], "rollback restore live verification failed")
                        live = restored
                    fresh = self.guarded(prior)
                except Exception:
                    # Scope still must be proven after a failed/ambiguous load.
                    # Unknown live drift is never deleted to hide a failure.
                    live, _ = self.owned_live(state)
                    restore_guard_failed = True
                    fresh = False
        if fresh:
            self.b.write_marker(self.marker(prior))
            state.update(committed=prior, pending=None, status="rolled_back_previous_fresh" if self.fresh(prior) else "rolled_back_previous_stale_protected")
        else:
            if live is not None:
                self.b.nft_check(self.delete); self.b.nft_apply(self.delete)
            need(self.b.live_table() is None, "rollback removal not verified")
            self.b.clear_marker()
            gap_status = "degraded_restore_guard_failed_stun_gap" if restore_guard_failed else ("rolled_back_stun_gap" if prior is None else "degraded_previous_expired_stun_gap")
            state.update(committed=None, pending=None, status=gap_status)
        state["last_rollback_reason"] = state["status"]
        self.b.write_state(state)
        self.b.disarm_timer("rollback", generation)
        self.b.disarm_timer("expire", generation)
        return {"status": state["status"], "stun_gap": not fresh, "stale_protected": fresh and not self.fresh(prior)}

    def _gap(self, state, reason):
        """Retire only proven owned policy when no independent guard is available."""
        live, _ = self.owned_live(state)
        if live is not None:
            self.b.nft_check(self.delete); self.b.nft_apply(self.delete)
        need(self.b.live_table() is None, "safe gap removal not verified")
        generations = set()
        if state["committed"]: generations.add(state["committed"]["generation"])
        if state["pending"]: generations.add(state["pending"]["generation"])
        self.b.clear_marker(); state.update(committed=None, pending=None, status=reason)
        self.b.write_state(state)
        for generation in generations:
            self.b.disarm_timer("rollback", generation); self.b.disarm_timer("expire", generation)
        return {"status": reason, "stun_gap": True}

    def recovery_state(self, generation=None):
        """Guard callback recovery from damaged state, using independent ownership.

        This never adopts an unmarked table or repairs unknown live drift.
        Read-only status/check do not invoke this destructive recovery path.
        """
        try:
            state = self.state()
            self.owned_live(state)
            return state, None
        except (ValueError, KeyError, TypeError) as original:
            marker = self.b.read_marker()
            need(isinstance(marker, dict) and set(marker) == {"schema", "server_id", "table", "generation", "fingerprint"}, "corrupt state; ownership marker unavailable")
            need(marker["schema"] == "vpn-stun-ownership/v1" and marker["server_id"] == self.config["server_id"] and marker["table"] == self.table and valid_generation(marker["generation"]) and valid_hash(marker["fingerprint"]), "corrupt state; independent ownership invalid")
            if generation is not None and generation != marker["generation"]:
                return None, {"status": "noop_stale_generation", "corrupt_state": True}
            live = self.b.live_table()
            need(live is None or self.fingerprint(live) == marker["fingerprint"], "corrupt state with live drift; manual recovery required")
            if live is not None:
                self.b.nft_check(self.delete); self.b.nft_apply(self.delete)
            need(self.b.live_table() is None, "corrupt state removal not verified")
            if hasattr(self.b, "quarantine_state"):
                self.b.quarantine_state()
            self.b.clear_marker()
            state = empty_state(self.config)
            state.update(status="corrupt_state_removed_owned_stun_gap", last_rollback_reason="invalid state; independent marker and exact live fingerprint verified")
            self.b.write_state(state)
            self.b.disarm_timer("rollback", marker["generation"])
            self.b.disarm_timer("expire", marker["generation"])
            return state, {"status": state["status"], "stun_gap": True, "error": str(original)[:256]}

    def expire(self, generation=None):
        need(generation is None or valid_generation(generation), "invalid expiry generation")
        with self.b.locked():
            state, recovery = self.recovery_state(generation)
            if recovery: return recovery
            if state["pending"]:
                pending = state["pending"]
                prior = pending.get("prior")
                if generation is not None and generation not in {pending["generation"], prior["generation"] if prior else None}:
                    self.b.disarm_timer("expire", generation)
                    return {"status": "noop_stale_generation"}
                _, actual = self.owned_live(state)
                old_expired = prior is not None and actual == prior["fingerprint"] and not self.guarded(prior)
                if self.b.now() >= pending["rollback_at"] or not self.fresh(pending["new"]) or not self.guarded(pending["new"]) or old_expired:
                    return self._rollback(state, pending["generation"])
                try:
                    self.b.arm_timer("rollback", pending["generation"], pending["rollback_at"])
                    need(self.b.timer_active("rollback", pending["generation"]), "pending rollback watchdog could not rearm")
                except Exception:
                    return self._rollback(state, pending["generation"])
                return {"status": "pending_rollback_guarded"}
            committed = state["committed"]
            if committed is None or generation is not None and committed["generation"] != generation:
                if generation is not None: self.b.disarm_timer("expire", generation)
                return {"status": "noop_stale_generation"}
            if self.guarded(committed):
                live, _ = self.owned_live(state)
                if live is None:
                    return self._gap(state, "missing_owned_policy_stun_gap")
                try:
                    self.b.arm_timer("expire", committed["generation"], self.expiry_at(committed))
                    need(self.b.timer_active("expire", committed["generation"]), "early expiry callback could not rearm")
                except Exception:
                    return self._gap(state, "degraded_expiry_guard_failed_stun_gap")
                if not self.fresh(committed):
                    state["status"] = "degraded_stale_protected"
                    self.b.write_state(state)
                    return {"status": state["status"], "stale_protected": True, "fresh": False, "stun_gap": False, "deadline": committed["deadline"], "enforcement_deadline": committed["enforcement_deadline"]}
                return {"status": "noop_still_fresh_rearmed"}
            live, _ = self.owned_live(state)
            if live is not None:
                self.b.nft_check(self.delete); self.b.nft_apply(self.delete)
            need(self.b.live_table() is None, "expiry removal not verified")
            self.b.clear_marker(); state.update(committed=None, status="expired_stun_gap")
            self.b.write_state(state)
            self.b.disarm_timer("expire", committed["generation"])
            return {"status": "expired_stun_gap", "stun_gap": True}

    def boot(self):
        with self.b.locked():
            state, recovery = self.recovery_state()
            if recovery: return recovery
            live, _ = self.owned_live(state)
            if state["pending"]:
                # Never restore an unaccepted generation. Retain only the prior
                # committed record, if any, for the fresh committed gate below.
                if live is not None:
                    self.b.nft_check(self.delete); self.b.nft_apply(self.delete)
                    need(self.b.live_table() is None, "boot pending removal not verified")
                abandoned_generation = state["pending"]["generation"]
                if state["committed"]:
                    self.b.write_marker(self.marker(state["committed"]))
                else:
                    self.b.clear_marker()
                state["pending"] = None
                self.b.write_state(state)
                self.b.disarm_timer("rollback", abandoned_generation)
                self.b.disarm_timer("expire", abandoned_generation)
                live = None
            committed = state["committed"]
            if not self.fresh(committed) or not self.guarded(committed):
                return self._gap(state, "boot_stun_gap")
            try:
                self.b.preflight()  # Activation only; missing bridge cannot block safe expiry cleanup.
                self.b.write_marker(self.marker(committed))
                self.b.arm_timer("expire", committed["generation"], self.expiry_at(committed))
                need(self.b.timer_active("expire", committed["generation"]), "boot expiry timer unavailable")
                need(self.fresh(committed) and self.guarded(committed), "boot deadline elapsed")
                if live is None:
                    self.b.nft_check(committed["policy"])
                    need(self.fresh(committed) and self.guarded(committed), "boot deadline elapsed after check")
                    self.b.nft_apply(committed["policy"])
                need(self.b.live_table() is not None and self.fingerprint(self.b.live_table()) == committed["fingerprint"], "boot live verification failed")
                need(self.fresh(committed) and self.guarded(committed), "boot deadline elapsed during load")
            except Exception:
                return self._gap(state, "degraded_boot_guard_failed_stun_gap")
            state["status"] = "boot_committed_fresh"; self.b.write_state(state)
            return {"status": state["status"], "generation": committed["generation"]}

    def status(self):
        with self.b.locked():
            state = self.state(); live, actual = self.owned_live(state)
            record = state["pending"]["new"] if state["pending"] else state["committed"]
            entries = parse_policy(record["policy"], self.config) if record else []
            fresh = self.fresh(record)
            guard = bool(record and self.b.timer_active("rollback" if state["pending"] else "expire", record["generation"]))
            protected = bool(record and live is not None and actual == record["fingerprint"] and self.guarded(record) and guard)
            status = "degraded_stale_protected" if protected and not fresh and state["pending"] is None else state["status"]
            if record and live is not None and not guard: status = "degraded_missing_guard"
            return {"status": status, "generation": record["generation"] if record else None, "pending": state["pending"] is not None, "live_fingerprint": actual, "deadline": record["deadline"] if record else None, "fresh": fresh, "stun_gap": live is None,
                    "protected": protected, "stale_protected": protected and not fresh and state["pending"] is None,
                    "guard_verified": guard,
                    "enforcement_deadline": record.get("enforcement_deadline", record["deadline"]) if record else None,
                    "evidence_age_deadline": record.get("age_deadline", record["deadline"]) if record else None,
                    "grace_remaining": max(0, record.get("enforcement_deadline", record["deadline"]) - self.b.now()) if record and not fresh and protected else 0,
                    "manifest_sha256": record["manifest_hash"] if record else None,
                    "ipv4_records": sum(x[0] == 4 for x in entries), "ipv6_records": sum(x[0] == 6 for x in entries),
                    "stale_records": 0 if fresh else len(entries), "last_rollback_reason": state.get("last_rollback_reason")}


class LinuxBackend:
    """Pinned root-owned configuration; fixed executables and confined artifacts."""
    def __init__(self, config_path, config_sha256):
        need(sys.platform.startswith("linux") and os.geteuid() == 0, "installed Linux root runtime required")
        self.config_path = str(config_path)
        self.config_sha256 = config_sha256
        raw = self.read(Path(config_path))
        need(valid_hash(config_sha256) and sha(raw) == config_sha256, "runtime config pin mismatch")
        self.config = adapter_config(json.loads(raw))
        self.adapter = self.config
        self.root = Path(self.config["state_root"])
        self.script = str(Path(self.config["install_root"]) / "scripts/stun_runtime.py")
        self.prefix = self.config["unit_prefix"]
        need(re.fullmatch(r"[a-z][a-z0-9-]{0,40}", self.prefix), "unsafe unit prefix")
        for value in (str(self.root), self.script, self.config_path):
            need(re.fullmatch(r"/[A-Za-z0-9_./-]+", value) and ".." not in Path(value).parts, "unsafe configured path")
        need(self.root != Path("/") and self.root != Path(self.config["install_root"]), "unconfined state root")
        need(self.config_path == self.config["runtime_config_path"], "runtime config path mismatch")
        need(str(Path(__file__).resolve()) == self.script, "runtime must execute approved installed code")
        self.secure_path(self.root, directory=True)
        self.secure_path(Path(self.script))
        namespace = self.config.get("network_namespace_path")
        if namespace:
            need(re.fullmatch(r"/run/netns/[a-z][a-z0-9-]{0,50}", namespace), "unsafe qualification namespace")
            self.secure_path(Path(namespace))
            need(number(self.config.get("qualification_expires_at")), "qualification lease required")
            self.namespace_inode = os.stat(namespace).st_ino
            need(os.stat("/proc/self/ns/net").st_ino == self.namespace_inode, "runtime outside approved namespace")

    @staticmethod
    def secure_path(path, directory=False):
        for item in [Path(path), *Path(path).parents]:
            info = item.lstat()
            need(info.st_uid == 0 and not stat.S_ISLNK(info.st_mode) and not info.st_mode & 0o022, "runtime path must be root-owned, non-symlink and not writable by others")
        info = Path(path).stat()
        need(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode), "runtime object type mismatch")

    def read(self, path):
        self.secure_path(path)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        need(len(data) <= MAX_BYTES, "runtime file exceeds limit")
        return data

    def read_optional(self, name):
        path = self.root / name
        return json.loads(self.read(path)) if path.exists() or path.is_symlink() else None

    def write(self, name, value):
        need(re.fullmatch(r"[a-z][a-z0-9-]*\.json", name), "invalid state filename")
        path = self.root / name
        if path.exists() or path.is_symlink():
            self.secure_path(path)
        # Calls for each name are serialized by its runtime/updater lock. A
        # killed writer can leave only an uncommitted uniquely named temporary.
        for orphan in self.root.glob("." + name + ".*"):
            if re.fullmatch(re.escape("." + name + ".") + r"[0-9a-f]{32}", orphan.name):
                self.secure_path(orphan); orphan.unlink()
        temporary = self.root / ("." + name + "." + uuid.uuid4().hex)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encode(value)); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @contextlib.contextmanager
    def locked(self):
        import fcntl
        path = self.root / "runtime.lock"
        if path.exists() or path.is_symlink():
            self.secure_path(path)
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)

    def now(self): return time.time()
    def clock_snapshot(self):
        return {"wall": self.now(), "monotonic": time.clock_gettime(time.CLOCK_BOOTTIME), "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    def new_generation(self): return uuid.uuid4().hex
    def preflight_readonly(self): return self.preflight(require_activation=False)
    def preflight(self, require_activation=True):
        activation = self.config.get("activation", {})
        if require_activation:
            need(activation.get("enabled") is True and valid_hash(activation.get("approval_sha256")), "activation authorization is not configured")
        if self.config.get("network_namespace_path"):
            need(self.now() < self.config["qualification_expires_at"], "qualification lease expired")
            need(os.stat("/proc/self/ns/net").st_ino == self.namespace_inode, "qualification namespace changed")
        addresses = json.loads(self.command(["/usr/sbin/ip", "-j", "addr", "show"]).stdout)
        local = {item.get("local") for interface in addresses for item in interface.get("addr_info", [])}
        need(set(self.config["public_addresses"]) <= local, "live configured public identity mismatch")
        need(set(self.config["forward_interfaces"]) <= {x.get("ifname") for x in addresses}, "qualified interface is absent")
    def read_state(self): return self.read_optional("state.json")
    def write_state(self, value): self.write("state.json", value)
    def read_marker(self): return self.read_optional("ownership.json")
    def write_marker(self, value): self.write("ownership.json", value)
    def clear_marker(self):
        path = self.root / "ownership.json"
        if path.exists() or path.is_symlink():
            self.secure_path(path); path.unlink()

    def quarantine_state(self):
        path = self.root / "state.json"
        if path.exists():
            self.secure_path(path)
            os.replace(path, self.root / ("state-corrupt-" + uuid.uuid4().hex + ".json"))
        files = sorted(self.root.glob("state-corrupt-*.json"), key=lambda x: x.stat().st_mtime)
        for old in files[:-4]:
            need(re.fullmatch(r"state-corrupt-[0-9a-f]{32}\.json", old.name), "unsafe quarantine entry")
            self.secure_path(old); old.unlink()
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(descriptor)
        finally: os.close(descriptor)

    @staticmethod
    def command(args, text=None, allow_failure=False):
        result = subprocess.run(args, input=text, capture_output=True, text=True, timeout=20, check=False, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C", "TZ": "UTC"})
        need(len(result.stdout) <= MAX_BYTES and len(result.stderr) <= MAX_BYTES, "command output exceeds bound")
        if not allow_failure:
            need(result.returncode == 0, "fixed runtime command failed: " + Path(args[0]).name)
        return result

    def live_table(self):
        tables = self.command(["/usr/sbin/nft", "-j", "list", "tables"]).stdout
        names = [x["table"] for x in json.loads(tables).get("nftables", []) if "table" in x]
        if not any(x.get("family") == "inet" and x.get("name") == self.config["table"] for x in names):
            return None
        return self.command(["/usr/sbin/nft", "-s", "-n", "-y", "list", "table", "inet", self.config["table"]]).stdout

    def callback_args(self, kind, generation):
        if hasattr(self, "config_path"):
            return [PYTHON, self.script, "--config", self.config_path, "--config-sha256", self.config_sha256, kind, "--generation", generation]
        # Test adapter compatibility, never reachable through the Linux CLI.
        return [PYTHON, INSTALLED_SCRIPT, "--state-dir", str(STATE_ROOT), kind, "--generation", generation]

    def unit_prefix(self): return getattr(self, "prefix", "vpn-stun")

    def verified_monotonic_timer(self, unit, deadline):
        value = self.command(["/usr/bin/systemctl", "show", unit + ".timer", "--property=TimersMonotonic", "--value"]).stdout.strip()
        match = re.fullmatch(r"\{ OnActiveUSec=(.*?) ; next_elapse=(.*?) \}", value)
        if match is None:
            return False
        interval = systemd_duration(match[1])
        due = systemd_duration(match[2])
        remaining = due - time.monotonic()
        if interval <= 0 or remaining < 0 or abs(remaining - (deadline - self.now())) > 2:
            return False
        namespace = self.command(["/usr/bin/systemctl", "show", unit + ".service", "--property=NetworkNamespacePath", "--value"]).stdout.strip()
        if namespace != self.config.get("network_namespace_path", ""):
            return False
        remain = self.command(["/usr/bin/systemctl", "show", unit + ".timer", "--property=RemainAfterElapse", "--value"]).stdout.strip()
        return remain == "no"

    def nft_check(self, payload): self.command(["/usr/sbin/nft", "-c", "-f", "-"], payload)
    def nft_apply(self, payload): self.command(["/usr/sbin/nft", "-f", "-"], payload)

    @staticmethod
    def timer_key(kind, generation):
        need(kind in {"rollback", "expire"} and valid_generation(generation), "invalid timer identity")
        return kind + "-" + generation

    def verified_timer(self, kind, generation, unit, deadline):
        need(re.fullmatch(re.escape(self.unit_prefix()) + "-" + self.timer_key(kind, generation) + r"-[0-9a-f]{12}", unit), "invalid persisted timer unit")
        active = self.command(["/usr/bin/systemctl", "is-active", "--quiet", unit + ".timer"], allow_failure=True)
        if active.returncode != 0:
            return False
        value = self.command(["/usr/bin/systemctl", "show", unit + ".service", "--property=ExecStart", "--value"]).stdout
        match = re.search(r"argv\[\]=(.*?) ;", value)
        expected = " ".join(self.callback_args(kind, generation))
        if match is None or match[1] != expected:
            return False
        raw_time = self.command(["/usr/bin/systemctl", "show", unit + ".timer", "--property=NextElapseUSecRealtime", "--value"]).stdout.strip()
        match = re.fullmatch(r"[A-Za-z]{3} ([0-9-]{10}) ([0-9:]{8})(?:\.([0-9]+))? UTC", raw_time)
        if match is None:
            return False  # Unknown systemd formatter requires separate qualification.
        observed = datetime.fromisoformat(match[1] + "T" + match[2]).replace(tzinfo=timezone.utc).timestamp()
        if match[3]: observed += float("0." + match[3])
        return abs(observed - math.ceil(deadline)) <= 1 and observed >= self.now() and (not hasattr(self, "config") or self.verified_monotonic_timer(unit, deadline))

    def timer_active(self, kind, generation):
        record = (self.read_optional("timers.json") or {}).get(self.timer_key(kind, generation))
        return bool(record) and self.verified_timer(kind, generation, record["unit"], record["deadline"])

    def arm_timer(self, kind, generation, deadline):
        key = self.timer_key(kind, generation)
        timers = self.read_optional("timers.json") or {}
        old = timers.get(key)
        if old:
            need(isinstance(old, dict) and set(old) == {"unit", "deadline"} and number(old["deadline"]), "invalid persisted timer record")
            need(isinstance(old["unit"], str) and re.fullmatch(re.escape(self.unit_prefix()) + "-" + key + r"-[0-9a-f]{12}", old["unit"]), "invalid persisted timer unit")
        if old and old["deadline"] == deadline and self.timer_active(kind, generation):
            return
        need(number(deadline) and self.now() < deadline, "cannot arm a past deadline")
        unit = self.unit_prefix() + "-" + key + "-" + uuid.uuid4().hex[:12]
        calendar = datetime.fromtimestamp(math.ceil(deadline), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        arguments = ["/usr/bin/systemd-run", "--quiet", "--collect", "--unit=" + unit, "--on-calendar=" + calendar, "--timer-property=AccuracySec=1s", "--timer-property=RemainAfterElapse=no", "--property=Type=oneshot", "--property=TimeoutStartSec=90s"]
        if hasattr(self, "config"):
            arguments += ["--on-active=" + str(max(0.1, deadline - self.now())) + "s"]
            if self.config.get("network_namespace_path"):
                arguments += ["--property=NetworkNamespacePath=" + self.config["network_namespace_path"]]
        self.command(arguments + self.callback_args(kind, generation))
        need(self.verified_timer(kind, generation, unit, deadline), "new systemd timer schedule/command not verified")
        timers[key] = {"unit": unit, "deadline": deadline}
        need(len(timers) <= 128, "timer bookkeeping bound exceeded")
        self.write("timers.json", timers)
        if old:
            self.command(["/usr/bin/systemctl", "stop", old["unit"] + ".timer"], allow_failure=True)

    def disarm_timer(self, kind, generation):
        timers = self.read_optional("timers.json") or {}
        old = timers.pop(self.timer_key(kind, generation), None)
        if old:
            need(re.fullmatch(re.escape(self.unit_prefix()) + "-" + self.timer_key(kind, generation) + r"-[0-9a-f]{12}", old["unit"]), "invalid timer record")
            self.command(["/usr/bin/systemctl", "stop", old["unit"] + ".timer"], allow_failure=True)
            self.write("timers.json", timers)

    def bundle(self, bundle_id):
        need(isinstance(bundle_id, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", bundle_id), "invalid fixed-root bundle ID")
        root = self.root / "bundles" / bundle_id
        self.secure_path(root, directory=True)
        names = {path.name for path in root.iterdir()}
        need(names <= BASE_FILES | UPDATE_FILES | {"activation-contract.json", "SHA256SUMS"}, "unexpected bundle file")
        return {name: self.read(root / name) for name in names}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--config-sha256", required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("check", "apply", "renew"):
        child = sub.add_parser(command); child.add_argument("--bundle-id", required=True); child.add_argument("--contract-sha256", required=True)
        if command == "apply": child.add_argument("--rollback-seconds", type=int, default=120)
        if command == "renew": child.add_argument("--acceptance-ref", required=True)
    child = sub.add_parser("commit"); child.add_argument("--generation", required=True); child.add_argument("--acceptance-ref", required=True)
    child = sub.add_parser("rollback"); child.add_argument("--generation", required=True)
    child = sub.add_parser("expire"); child.add_argument("--generation")
    sub.add_parser("status"); sub.add_parser("boot")
    args = parser.parse_args(argv)
    try:
        backend = LinuxBackend(args.config, args.config_sha256); runtime = Runtime(backend)
        if args.command in ("check", "apply", "renew"):
            files = backend.bundle(args.bundle_id)
            result = runtime.check(files, args.contract_sha256) if args.command == "check" else runtime.renew(files, args.contract_sha256, args.acceptance_ref) if args.command == "renew" else runtime.apply(files, args.contract_sha256, args.rollback_seconds)
        elif args.command == "commit": result = runtime.commit(args.generation, args.acceptance_ref)
        elif args.command in ("rollback", "expire"): result = getattr(runtime, args.command)(args.generation)
        else: result = getattr(runtime, args.command)()
        if result.get("stun_gap") is True or result.get("stale_protected") is True:
            print(json.dumps(result, sort_keys=True), file=sys.stderr); return 1
        print(json.dumps(result, sort_keys=True)); return 0
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "rejected_or_degraded", "error": str(exc), "runtime_preparation_only_until_qualified": True}), file=sys.stderr); return 2


if __name__ == "__main__":
    raise SystemExit(main())
