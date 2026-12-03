#!/usr/bin/env python3
"""Autonomous bounded STUN refresh. No AI, shell, packages or client changes.

Production run requires an explicitly enabled, hash-pinned root-owned policy.
dry-run replays existing evidence without DNS, runtime changes or scheduling.
"""
from __future__ import annotations

import argparse
import contextlib
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import uuid

import stun_endpoints as stun

VERSION = "1.1.2"
HASH = r"[0-9a-f]{64}"
STATE_SCHEMA = "vpn-stun-updater-state/v1"


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="microseconds")


def validate_settings(policy, query_count):
    s = dict(policy["scheduler"])
    grace = policy.get("stale_grace_seconds", 0)
    stun.require(type(grace) is int and 0 <= grace <= 30, "invalid bounded stale grace")
    s["stale_grace_seconds"] = grace
    for field in ("min_interval_seconds", "max_interval_seconds", "retry_initial_seconds", "retry_max_seconds", "max_attempts_per_hour", "max_queries_per_hour", "safety_margin_seconds", "collection_overhead_seconds", "history_limit", "retain_runs", "max_disk_bytes", "max_events", "rollback_seconds", "health_interval_seconds"):
        stun.require(type(s.get(field)) is int and s[field] > 0, "invalid scheduler limit: " + field)
    stun.require(1 <= s["min_interval_seconds"] <= s["max_interval_seconds"] <= 3600, "interval limits")
    stun.require(s["min_interval_seconds"] <= s["retry_initial_seconds"] <= s["retry_max_seconds"] <= 3600, "retry limits")
    stun.require(type(s.get("refresh_fraction")) in (int, float) and 0 < s["refresh_fraction"] <= 0.75, "refresh fraction")
    stun.require(s["max_attempts_per_hour"] <= 720 and query_count <= s["max_queries_per_hour"] <= 92160, "request rate limits")
    stun.require(s["history_limit"] <= policy.get("max_history_snapshots", 32) <= 128 and s["retain_runs"] <= 256, "retention limits")
    stun.require(s["max_events"] <= 4096 and s["max_disk_bytes"] <= 1024**3, "storage limits")
    stun.require(s["health_interval_seconds"] == 86400 and s["rollback_seconds"] <= 300, "health/rollback limits")
    s["query_count"] = query_count
    s["collection_budget_seconds"] = math.ceil(query_count / 4) * (policy["request_timeout_seconds"] + 2) + s["collection_overhead_seconds"]
    stun.require(s["collection_budget_seconds"] <= 60, "collection budget exceeds qualified oneshot runtime")
    return s


def next_due(now, deadline, settings, latency_highwater=0, failures=0, enforcement_deadline=None):
    """Schedule from actual completion time, leaving a collection+timer budget.

    An unschedulable TTL never becomes healthy just because min interval wins.
    A retry may be later than expiry: independent runtime expiry owns that gap.
    """
    stun.require(all(type(x) in (int, float) and math.isfinite(x) for x in (now, latency_highwater)), "scheduler clock/latency")
    budget = max(settings["collection_budget_seconds"], latency_highwater) + settings["safety_margin_seconds"]
    retry = min(settings["retry_max_seconds"], settings["retry_initial_seconds"] * (2 ** min(max(failures - 1, 0), 16)))
    if deadline is None:
        return {"next_due": now + retry, "status": "no_fresh_policy", "collection_budget": budget}
    stun.require(type(deadline) in (int, float) and math.isfinite(deadline), "invalid deadline")
    if enforcement_deadline is None: enforcement_deadline = deadline
    stun.require(type(enforcement_deadline) in (int, float) and math.isfinite(enforcement_deadline), "invalid enforcement deadline")
    enforcement_deadline = min(enforcement_deadline, deadline + settings.get("stale_grace_seconds", 0))
    remaining = deadline - now
    if enforcement_deadline > deadline and now < enforcement_deadline:
        if 0 < remaining <= budget + settings["min_interval_seconds"]:
            boundary = max(now + settings["min_interval_seconds"], deadline + 1)
            if boundary + budget < enforcement_deadline:
                return {"next_due": boundary, "status": "awaiting_freshness_boundary", "collection_budget": budget}
        elif remaining <= 0:
            room = enforcement_deadline - now - budget
            delay = max(settings["min_interval_seconds"], min(retry, room))
            return {"next_due": now + delay, "status": "retry_stale_protected", "collection_budget": budget, "budget_fits": now + delay + budget < enforcement_deadline}
    remaining = min(deadline, enforcement_deadline) - now
    if remaining <= budget + settings["min_interval_seconds"]:
        # A retained old tuple may be the only short deadline. Retry just after
        # its expiry when useful, without sub-minimum busy loops or stale use.
        delay = max(settings["min_interval_seconds"], min(retry, remaining + 1)) if remaining > 0 else retry
        return {"next_due": now + delay, "status": "short_ttl_unserviceable" if remaining > 0 else "expired_stun_gap", "collection_budget": budget}
    delay = min(settings["max_interval_seconds"], remaining * settings["refresh_fraction"], remaining - budget)
    if failures:
        delay = min(delay, retry)
    return {"next_due": now + max(settings["min_interval_seconds"], delay), "status": "retry_fresh_lkg" if failures else "scheduled_fresh", "collection_budget": budget}


def protected(status):
    """Legacy grace=0 runtimes expose freshness only; never infer stale eligibility."""
    return bool(status.get("protected", status.get("fresh")) and not status.get("stun_gap"))


def compact_history(rows, current, catalog_path, policy_path, domains_path, allow_path, artifact_root, now):
    """Keep whole original snapshots witnessing the longest still-valid tuple TTL.

    No synthesized observation, timestamp, TTL, or hash. Ties prefer newest
    snapshot, preventing unchanged answers from accumulating every old file.
    """
    catalog, policy = stun.load_config(catalog_path, policy_path)
    allow = stun.selected_evidence(domains_path, allow_path, catalog)
    ch, ph = stun.digest(Path(catalog_path).read_bytes()), stun.digest(Path(policy_path).read_bytes())
    limit = policy.get("max_history_snapshots", 32)
    stun.require(isinstance(rows, list) and len(rows) <= limit, "history input bound")
    all_rows = rows + ([current] if current else [])
    known, witnesses, created = {}, {}, {}
    by_name = {item["qname"]: item for item in catalog["endpoints"]}
    for row in all_rows:
        stun.require(isinstance(row, dict) and set(row) == {"path", "sha256"} and re.fullmatch(HASH, row["sha256"]), "invalid history row")
        path = stun.history_reference(row["path"], artifact_root)
        stun.require(path.stat().st_size <= 16 * 1024 * 1024, "snapshot size bound")
        raw = path.read_bytes(); stun.require(stun.digest(raw) == row["sha256"], "history snapshot hash mismatch")
        if row["sha256"] in known:
            stun.require(known[row["sha256"]] == row, "duplicate history hash/path")
            continue
        snapshot = json.loads(raw); stamp = stun.instant(snapshot["created_at"])
        stun.require(stamp <= now, "history from future")
        # Validate original complete matrix even when all of its TTLs expired.
        records = stun.snapshot_records(snapshot, ch, ph, policy, stamp)
        known[row["sha256"]] = row; created[row["sha256"]] = stamp
        for key, obs in records.items():
            values, _ = stun.response_addresses(obs, policy, allow, now, False, only_unexpired=True)
            age_deadline = min(stamp, stun.instant(obs["observed_at"])) + policy["max_snapshot_age_seconds"]
            for address, ttl_deadline in values:
                expiry = min(ttl_deadline, age_deadline)
                if expiry <= now:
                    continue
                identity = (address, by_name[key[0]]["port"])
                choice = (expiry, stamp, row["sha256"])
                if choice > witnesses.get(identity, (-1, -1, "")):
                    witnesses[identity] = choice
    winners = {choice[2] for choice in witnesses.values()}
    if current:
        winners.add(current["sha256"])
    stun.require(len(winners) <= limit, "history capacity exhausted; no live evidence evicted")
    return [known[key] for key in sorted(winners, key=lambda x: (created[x], x))]


class UpdateService:
    """Injectable orchestration; only backend touches disk/DNS/systemd/runtime."""
    def __init__(self, backend):
        self.b = backend
        self.s = backend.settings

    def _state(self):
        value = self.b.read_state()
        if value is None:
            return {"schema": STATE_SCHEMA, "config_sha256": self.b.config_sha256, "attempts": [], "failures": 0, "history": [], "current": None, "prepared": None, "events": [], "latency_highwater": 0, "last_wall": None, "status": "never_run"}
        stun.require(value.get("schema") == STATE_SCHEMA and value.get("config_sha256") == self.b.config_sha256, "updater state/config drift; explicit migration required")
        stun.require(isinstance(value.get("attempts"), list) and len(value["attempts"]) <= self.s["max_attempts_per_hour"], "attempt ledger bound")
        stun.require(all(type(x) in (int, float) and math.isfinite(x) and x >= 0 for x in value["attempts"]) and value["attempts"] == sorted(value["attempts"]), "invalid attempt timestamps")
        stun.require(value.get("last_wall") is None or type(value["last_wall"]) in (int, float) and math.isfinite(value["last_wall"]) and value["last_wall"] >= 0, "invalid persisted clock")
        stun.require(not value["attempts"] or value["last_wall"] is not None and value["attempts"][-1] <= value["last_wall"], "attempt newer than persisted clock")
        stun.require(type(value.get("failures")) is int and value["failures"] >= 0, "invalid failure count")
        stun.require(type(value.get("latency_highwater")) in (int, float) and math.isfinite(value["latency_highwater"]) and value["latency_highwater"] >= 0, "invalid persisted latency")
        stun.require(isinstance(value.get("history"), list) and len(value["history"]) <= self.s["history_limit"], "history state bound")
        return value

    def _save(self, state, event=None):
        if event:
            state["events"] = (state.get("events", []) + [{"at": self.b.now(), **event}])[-self.s["max_events"]:]
        self.b.write_state(state)

    def _reconcile(self, state):
        runtime = self.b.runtime.status()
        if runtime.get("pending"):
            # A crashed refresh must not accidentally accept an uncommitted load.
            self.b.runtime.rollback(runtime["generation"])
            state["last_rollback_reason"] = "recovered interrupted pending refresh"
            runtime = self.b.runtime.status()
        if runtime.get("deadline") is not None and not runtime.get("protected", runtime.get("fresh")):
            self.b.runtime.expire(runtime.get("generation"))
            runtime = self.b.runtime.status()
        elif runtime.get("fresh") and runtime.get("stun_gap"):
            self.b.runtime.boot()
            runtime = self.b.runtime.status()
        prepared = state.get("prepared")
        if prepared:
            record = self.b.committed()
            if record and record["manifest_hash"] == prepared["manifest_sha256"] and protected(runtime):
                state["current"] = prepared
                state["history"] = prepared["history"]
            state["prepared"] = None
            self._save(state, {"event": "reconciled_after_interruption"})
        return runtime

    def run(self, dry_run=False):
        with self.b.locked():
            state = self._state()
            if dry_run:
                stun.require(state.get("current") is not None, "dry-run requires existing evidence; never collects DNS")
                try:
                    result = self.b.prepare(state["history"], state["current"], dry_run=True)
                    self.b.runtime.check(result["files"], result["contract_sha256"])
                    return {"status": "dry_run_checked", "manifest_sha256": result["manifest_sha256"], "deadline": result["deadline"], "dns_queries": 0, "runtime_changed": False}
                finally:
                    self.b.cleanup_dry_run()
            stun.require(self.b.activation_enabled, "autonomous activation not approved in pinned config")
            observed = self._reconcile(state)
            now = self.b.now()
            if state["last_wall"] is not None and now < state["last_wall"]:
                # Do not silently reset the rate window on a backward clock jump.
                state["status"] = "clock_regression_degraded"
                self.b.schedule(state["last_wall"] + self.s["min_interval_seconds"])
                self._save(state, {"event": "clock_regression"})
                return self._status(state)
            state["attempts"] = [x for x in state["attempts"] if now - x < 3600]
            if state["attempts"] and now < state["attempts"][-1] + self.s["min_interval_seconds"]:
                state["status"] = "minimum_interval_deferred"
                state["next_due"] = state["attempts"][-1] + self.s["min_interval_seconds"]
                self.b.schedule(state["next_due"])
                self._save(state, {"event": "minimum_interval"})
                return self._status(state)
            capacity = min(self.s["max_attempts_per_hour"], self.s["max_queries_per_hour"] // self.s["query_count"])
            if len(state["attempts"]) >= capacity:
                state["next_due"] = state["attempts"][0] + 3600
                state["status"] = "rate_limited"
                self.b.schedule(state["next_due"])
                self._save(state, {"event": "rate_limit"})
                return self._status(state)
            state["attempts"].append(now); state["last_wall"] = now
            state["status"] = "collecting"
            # A consumed one-shot cannot be our only recovery mechanism. Arm
            # its successor BEFORE DNS, compilation, native check or mutation.
            guard = now + max(self.s["collection_budget_seconds"], state["latency_highwater"]) + self.s["retry_max_seconds"] + self.s["safety_margin_seconds"]
            self.b.schedule(guard)
            self._save(state, {"event": "attempt_started", "reserved_queries": self.s["query_count"]})
            started = self.b.monotonic()
            try:
                self.b.prune(state)
                self.b.last_collection_summary = None
                result = self.b.prepare(state["history"], state["current"])
                state["last_attempt_resolvers"] = getattr(self.b, "last_collection_summary", None)
                finished = self.b.now()
                elapsed = self.b.monotonic() - started
                stun.require(elapsed >= 0 and finished >= now and abs((finished - now) - elapsed) <= self.s["safety_margin_seconds"], "clock discontinuity during collection")
                state["latency_highwater"] = max(state["latency_highwater"], elapsed)
                plan = next_due(finished, result["deadline"], self.s, state["latency_highwater"], enforcement_deadline=result.get("enforcement_deadline", result["deadline"]))
                current = self.b.committed()
                same_policy = bool(current and current["policy"] == result["files"]["initial.nft"].decode("ascii"))
                eligible_boundary_renewal = plan["status"] == "awaiting_freshness_boundary" and same_policy and protected(self.b.runtime.status())
                stun.require(plan["status"] == "scheduled_fresh" or eligible_boundary_renewal, "short_ttl_unserviceable")
                receipt = {key: result[key] for key in ("recipe", "recipe_sha256", "manifest_sha256", "snapshot", "history", "deadline", "policy_sha256", "run_id")}
                receipt["statistics"] = result.get("statistics")
                receipt["enforcement_deadline"] = result.get("enforcement_deadline", result["deadline"])
                receipt["age_deadline"] = result.get("age_deadline", result["deadline"])
                state["prepared"] = receipt
                self._save(state, {"event": "candidate_prepared", "manifest_sha256": result["manifest_sha256"]})
                self.b.runtime.check(result["files"], result["contract_sha256"])
                stun.require(self.b.now() >= now and abs((self.b.now() - now) - (self.b.monotonic() - started)) <= self.s["safety_margin_seconds"], "clock discontinuity before runtime mutation")
                current = self.b.committed()
                acceptance = stun.digest(stun.encoded({"approval_sha256": self.b.approval_sha256, "contract_sha256": result["contract_sha256"], "automated_checks": "source replay, native syntax, exact live ownership/post-load fingerprint; not user traffic acceptance"}))
                if current and current["policy"] == result["files"]["initial.nft"].decode("ascii"):
                    action = self.b.runtime.renew(result["files"], result["contract_sha256"], acceptance)
                    kind = "renewed_without_nft_mutation"
                else:
                    action = self.b.runtime.apply(result["files"], result["contract_sha256"], self.s["rollback_seconds"])
                    generation = action["generation"]
                    try:
                        self.b.runtime.commit(generation, acceptance)
                    except Exception:
                        self.b.runtime.rollback(generation)
                        state["last_rollback_reason"] = "automatic rollback after commit failure"
                        raise
                    kind = "atomic_update_committed"
                actual = self.b.runtime.status()
                stun.require(actual.get("fresh") and protected(actual) and not actual.get("pending"), "runtime postcommit health failed")
                state.update(current=receipt, history=receipt["history"], prepared=None, failures=0, status=kind)
                completed = self.b.now()
                plan = next_due(completed, actual["deadline"], self.s, state["latency_highwater"], enforcement_deadline=actual.get("enforcement_deadline", actual["deadline"]))
                state["next_due"] = plan["next_due"]; state["scheduler_status"] = plan["status"]
                state["last_success"] = completed; state["last_wall"] = completed
                # Durable reconciliation references before replacing the guard.
                self._save(state, {"event": kind, "generation": actual["generation"], "deadline": actual["deadline"]})
                self.b.schedule(state["next_due"])
                self.b.prune(state)
            except Exception as exc:
                state["failures"] += 1
                state["last_attempt_resolvers"] = getattr(self.b, "last_collection_summary", None)
                actual = self.b.runtime.status()
                if actual.get("pending"):
                    self.b.runtime.rollback(actual["generation"])
                    state["last_rollback_reason"] = "automatic rollback after refresh failure"
                    actual = self.b.runtime.status()
                if actual.get("deadline") is not None and not actual.get("protected", actual.get("fresh")):
                    self.b.runtime.expire(actual.get("generation"))
                    actual = self.b.runtime.status()
                plan = next_due(self.b.now(), actual.get("deadline") if protected(actual) else None, self.s, state["latency_highwater"], state["failures"], enforcement_deadline=actual.get("enforcement_deadline", actual.get("deadline")))
                failure_status = "refresh_failed_fresh_lkg" if actual.get("fresh") and protected(actual) else ("refresh_failed_stale_protected" if protected(actual) else "refresh_failed_stun_gap")
                state.update(status=failure_status, next_due=plan["next_due"], scheduler_status=plan["status"], last_error=str(exc)[:512])
                self._save(state, {"event": "refresh_failed", "error": str(exc)[:512], "fresh_lkg_deadline": actual.get("deadline"), "stun_gap": actual.get("stun_gap")})
                self.b.schedule(state["next_due"])
            return self._status(state)

    def _status(self, state):
        actual = self.b.runtime.status()
        attempts = sum(0 <= self.b.now() - x < 3600 for x in state["attempts"])
        current = state.get("current") or {}
        record = self.b.committed()
        stats = current.get("statistics") if record and record["manifest_hash"] == current.get("manifest_sha256") else None
        stale = sum(x <= self.b.now() for x in stats["tuple_expiries"]) if stats and not actual.get("stun_gap") else (0 if actual.get("stun_gap") else None)
        summary = {k: v for k, v in stats.items() if k != "tuple_expiries"} if stats else None
        last_known = summary
        if actual.get("stun_gap"): summary = None
        result = {"status": state["status"], "runtime": actual, "updater_version": VERSION, "compiler_version": stun.VERSION, "active_manifest_sha256": record["manifest_hash"] if record and not actual.get("stun_gap") else None, "last_success": state.get("last_success"), "active_statistics": summary, "last_known_statistics": last_known, "last_rollback_reason": state.get("last_rollback_reason"), "last_attempt_resolvers": state.get("last_attempt_resolvers"), "stale_entries_active": stale, "next_due": state.get("next_due"), "schedule_active": self.b.schedule_active(), "scheduler_status": state.get("scheduler_status"), "last_error": state.get("last_error"), "attempts_last_hour": attempts, "reserved_dns_queries_last_hour": attempts * self.s["query_count"], "max_attempts_per_hour": self.s["max_attempts_per_hour"], "max_dns_queries_per_hour": self.s["max_queries_per_hour"], "history_snapshots": len(state["history"]), "latency_highwater_seconds": state["latency_highwater"], "activation_enabled": self.b.activation_enabled}

        result["last_update_status"] = state["status"]
        result["stale_grace_seconds"] = self.s.get("stale_grace_seconds", 0)
        if actual.get("stale_protected") and not state["status"].startswith("refresh_failed"):
            result["status"] = "stale_protected"
        return result

    def status(self):
        with self.b.locked(): return self._status(self._state())

    def health(self):
        with self.b.locked():
            state = self._state(); result = self._status(state)
            timer_ok = self.b.schedule_active()
            result["schedule_active"] = timer_ok
            result["healthy"] = bool(result["runtime"].get("fresh") and protected(result["runtime"]) and timer_ok and state.get("scheduler_status") in {"scheduled_fresh", "awaiting_freshness_boundary"} and state["status"] in {"atomic_update_committed", "renewed_without_nft_mutation"})
            self._save(state, {"event": "daily_health", "healthy": result["healthy"], "schedule_active": timer_ok})
            return result


class LinuxBackend:
    """Root-owned fixed executable contract; injectable service above is offline-testable."""
    def __init__(self, config_path, config_sha256):
        import stun_runtime as runtime
        self.rb = runtime.LinuxBackend(config_path, config_sha256)
        policy_raw = self.rb.read(config_path)
        stun.require(stun.digest(policy_raw) == config_sha256, "updater config hash mismatch")
        self.policy = json.loads(policy_raw)
        self.config_path = str(config_path); self.config_sha256 = config_sha256
        self.root = Path(self.policy["state_root"])
        self.install_root = Path(self.policy["install_root"])
        self.script = self.install_root / "scripts/stun_update.py"
        stun.require(Path(__file__).resolve() == self.script, "updater must use approved installed path")
        self.rb.secure_path(self.script)
        self.runtime = runtime.Runtime(self.rb, self.rb.adapter)
        self.inputs = {}
        for key in ("catalog", "domains", "allow"):
            entry = self.policy["inputs"][key]
            path = relative_file(self.install_root, entry["path"])
            raw = self.rb.read(path)
            stun.require(re.fullmatch(HASH, entry["sha256"]) and stun.digest(raw) == entry["sha256"], "approved input changed: " + key)
            self.inputs[key] = path
        catalog, _ = stun.load_config(self.inputs["catalog"], config_path)
        self.settings = validate_settings(self.policy, len(catalog["endpoints"]) * len(stun.QTYPES) * len(stun.RESOLVERS))
        activation = self.policy["activation"]
        stun.require(type(activation.get("enabled")) is bool and (not activation["enabled"] or re.fullmatch(HASH, activation.get("approval_sha256") or "")), "explicit activation approval required")
        self.activation_enabled = activation["enabled"]
        self.approval_sha256 = activation.get("approval_sha256")

    def now(self): return time.time()
    def monotonic(self): return time.monotonic()
    def read_state(self): return self.rb.read_optional("updater.json")
    def write_state(self, value): self.rb.write("updater.json", value)

    @contextlib.contextmanager
    def locked(self):
        import fcntl
        path = self.root / "updater.lock"
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            self.rb.secure_path(path)
            try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc: raise stun.ValidationError("updater already running") from exc
            yield
        finally:
            os.close(fd)

    def committed(self):
        with self.rb.locked(): return self.runtime.state().get("committed")

    def prepare(self, history, previous, dry_run=False):
        import stun_runtime_bundle as bundle
        run_id = "run-" + uuid.uuid4().hex
        directory = self.root / "updates" / run_id
        if dry_run:
            stun.require(shutil.disk_usage(self.root).free >= self.sized_attempt_budget() * 2, "insufficient dry-run disk reserve")
            existing = self.root / "updates"
            total = 0
            if existing.exists():
                for item in existing.rglob("*"):
                    self.rb.secure_path(item, directory=item.is_dir())
                    if item.is_file(): total += item.stat().st_size
            stun.require(total + self.sized_attempt_budget() <= self.settings["max_disk_bytes"], "dry-run storage cap reached")
            self.dry_run_directory = directory
        directory.mkdir(parents=True, mode=0o700 if os.name == "posix" else 0o777)
        self.rb.secure_path(directory, directory=True)
        if os.name == "posix":
            for path in (directory, directory.parent, self.root):
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
                try: os.fsync(fd)
                finally: os.close(fd)
        # Copy approved inputs so replay is immutable even across future releases.
        paths = {}
        for key, source in {**self.inputs, "policy": Path(self.config_path)}.items():
            raw = self.rb.read(source)
            expected = self.config_sha256 if key == "policy" else self.policy["inputs"][key]["sha256"]
            stun.require(stun.digest(raw) == expected, "input changed during refresh")
            paths[key] = directory / (key + (".json" if key in {"catalog", "policy"} else ".txt"))
            stun.immutable_file(paths[key], raw)
        snapshot = directory / "snapshot.json"
        if dry_run:
            row = previous["snapshot"]
            raw = self.rb.read(relative_file(self.root, row["path"]))
            stun.require(stun.digest(raw) == row["sha256"], "dry-run snapshot hash")
            stun.immutable_file(snapshot, raw)
            collected = {"sha256": row["sha256"]}
        else:
            collected = stun.collect(paths["catalog"], paths["policy"], snapshot, artifact_root=self.root)
        self.last_collection_summary = {}
        for obs in stun.read_json(snapshot)["observations"]:
            item = self.last_collection_summary.setdefault(obs["resolver"], {"ok": 0, "errors": 0, "rcode_counts": {}})
            item["ok" if obs["status"] == "ok" else "errors"] += 1
            rcode = str(obs.get("response", {}).get("Status", "transport_error"))
            item["rcode_counts"][rcode] = item["rcode_counts"].get(rcode, 0) + 1
        current = {"path": snapshot.relative_to(self.root).as_posix(), "sha256": collected["sha256"]}
        # Dry-run uses the same original hash/path to avoid aliasing duplicate evidence.
        rows = [r for r in history if r["sha256"] != current["sha256"]]
        kept = compact_history(rows, current, paths["catalog"], paths["policy"], paths["domains"], paths["allow"], self.root, self.now())
        old = [r for r in kept if r["sha256"] != current["sha256"]]
        extras = {}
        if old:
            history_path = directory / "history.json"
            raw = stun.encoded({"schema": "vpn-stun-reviewed-history/v1", "snapshots": old})
            stun.immutable_file(history_path, raw)
            extras = {"history_path": history_path, "history_reviewed_sha256": stun.digest(raw)}
        result = stun.compile_candidate(paths["catalog"], paths["policy"], snapshot, current["sha256"], paths["domains"], paths["allow"], directory / "candidate", now=iso(self.now()), artifact_root=self.root, **extras)
        recipe = {"schema": "vpn-stun-bundle-recipe/v1", "candidate": (directory / "candidate").relative_to(self.root).as_posix(), "manifest_sha256": result["manifest_sha256"], "snapshot": current["path"], **{k: p.relative_to(self.root).as_posix() for k, p in paths.items()}}
        if old: recipe["history"] = extras["history_path"].relative_to(self.root).as_posix()
        recipe_path = directory / "recipe.json"; raw = stun.encoded(recipe); stun.immutable_file(recipe_path, raw)
        kwargs = {}
        status = self.runtime.status()
        if previous and protected(status):
            kwargs = {"previous_recipe": relative_file(self.root, previous["recipe"]), "previous_hash": previous["recipe_sha256"]}
        built = bundle.build(recipe_path, stun.digest(raw), directory / "bundle", now=iso(self.now()), artifact_root=self.root, **kwargs)
        files = {path.name: self.rb.read(path) for path in (directory / "bundle").iterdir()}
        contract = json.loads(files["activation-contract.json"])
        endpoints = stun.read_json(directory / "candidate/endpoints.json")
        statistics = {"tuple_count": len(endpoints), "ipv4_count": sum(x["family"] == 4 for x in endpoints), "ipv6_count": sum(x["family"] == 6 for x in endpoints), "tuple_expiries": [x["expires_at_epoch"] for x in endpoints], "resolver_summary": self.last_collection_summary}
        return {"files": files, "contract_sha256": built["contract_sha256"], "recipe": recipe_path.relative_to(self.root).as_posix(), "recipe_sha256": stun.digest(raw), "manifest_sha256": result["manifest_sha256"], "snapshot": current, "history": kept, "deadline": contract["current_deadline_epoch"], "enforcement_deadline": contract["current_enforcement_deadline_epoch"], "age_deadline": contract["current_evidence_age_deadline_epoch"], "policy_sha256": stun.digest(files["initial.nft"]), "run_id": run_id, "statistics": statistics}

    def callback_argv(self):
        return ["/usr/bin/python3", str(self.script), "--config", self.config_path, "--config-sha256", self.config_sha256, "run"]

    def cleanup_dry_run(self):
        directory = getattr(self, "dry_run_directory", None)
        if directory and directory.exists():
            stun.require(directory.resolve().parent == (self.root / "updates").resolve() and re.fullmatch(r"run-[0-9a-f]{32}", directory.name), "dry-run cleanup confinement")
            self.rb.secure_path(directory, directory=True)
            shutil.rmtree(directory)
        self.dry_run_directory = None

    def _verified_schedule(self, unit, deadline):
        stun.require(re.fullmatch(re.escape(self.policy["unit_prefix"]) + r"-refresh-[0-9a-f]{32}", unit), "unsafe refresh timer identity")
        if self.rb.command(["/usr/bin/systemctl", "is-active", "--quiet", unit + ".timer"], allow_failure=True).returncode:
            return False
        text = self.rb.command(["/usr/bin/systemctl", "show", unit + ".service", "--property=ExecStart", "--value"]).stdout
        match = re.search(r"argv\[\]=(.*?) ;", text)
        if match is None or match[1] != " ".join(self.callback_argv()): return False
        text = self.rb.command(["/usr/bin/systemctl", "show", unit + ".timer", "--property=NextElapseUSecRealtime", "--value"]).stdout.strip()
        match = re.fullmatch(r"[A-Za-z]{3} ([0-9-]{10}) ([0-9:]{8})(?:\.([0-9]+))? UTC", text)
        if match is None: return False
        actual = stun.instant(match[1] + "T" + match[2] + "+00:00") + (float("0." + match[3]) if match[3] else 0)
        return abs(actual - math.ceil(deadline)) <= 1 and actual >= self.now() and self.rb.verified_monotonic_timer(unit, deadline)

    def schedule_active(self):
        old = self.rb.read_optional("refresh-timer.json")
        return bool(old and self._verified_schedule(old["unit"], old["deadline"]))

    def schedule(self, deadline):
        stun.require(type(deadline) in (int, float) and math.isfinite(deadline) and deadline > self.now(), "refresh deadline must be future")
        old = self.rb.read_optional("refresh-timer.json")
        unit = self.policy["unit_prefix"] + "-refresh-" + uuid.uuid4().hex
        calendar = datetime.fromtimestamp(math.ceil(deadline), timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        args = ["/usr/bin/systemd-run", "--quiet", "--collect", "--unit=" + unit, "--on-calendar=" + calendar, "--on-active=" + str(max(1, math.ceil(deadline - self.now()))) + "s", "--timer-property=AccuracySec=1s", "--timer-property=RemainAfterElapse=no", "--property=Type=oneshot", "--property=CPUQuota=40%", "--property=TimeoutStartSec=90s", "--property=StandardOutput=null", "--property=StandardError=journal", "--property=LogRateLimitIntervalSec=1h", "--property=LogRateLimitBurst=120"]
        if self.policy.get("network_namespace_path"):
            args.append("--property=NetworkNamespacePath=" + self.policy["network_namespace_path"])
        self.rb.command(args + self.callback_argv())
        if not self._verified_schedule(unit, deadline):
            self.rb.command(["/usr/bin/systemctl", "stop", unit + ".timer"], allow_failure=True)
            raise stun.ValidationError("refresh timer schedule/argv not verified")
        self.rb.write("refresh-timer.json", {"unit": unit, "deadline": deadline})
        if old:
            stun.require(re.fullmatch(re.escape(self.policy["unit_prefix"]) + r"-refresh-[0-9a-f]{32}", old["unit"]), "invalid old timer identity")
            self.rb.command(["/usr/bin/systemctl", "stop", old["unit"] + ".timer"], allow_failure=True)

    def prune(self, state):
        root = self.root / "updates"
        reserve = self.sized_attempt_budget()
        stun.require(reserve <= self.settings["max_disk_bytes"], "attempt reserve exceeds storage cap")
        stun.require(shutil.disk_usage(self.root).free >= reserve * 2, "insufficient free disk reserve")
        if not root.exists(): return
        self.rb.secure_path(root, directory=True)
        protected = set()
        def pin(path):
            parts = Path(path).parts
            stun.require(len(parts) >= 2 and parts[0] == "updates" and re.fullmatch(r"run-[0-9a-f]{32}", parts[1]), "unsafe retained run reference")
            protected.add(parts[1])
        for row in state.get("history", []): pin(row["path"])
        for item in (state.get("current"), state.get("prepared")):
            if item:
                pin(item["recipe"])
                for row in item["history"]: pin(row["path"])
        # A committed recipe embeds history paths even if future compaction no
        # longer needs them; protected runs' references remain replayable.
        for item in (state.get("current"), state.get("prepared")):
            if not item: continue
            recipe = relative_file(self.root, item["recipe"])
            if recipe.exists():
                value = json.loads(self.rb.read(recipe))
                if value.get("history"):
                    hist = json.loads(self.rb.read(relative_file(self.root, value["history"])))
                    for row in hist["snapshots"]: pin(row["path"])
        runs = []
        total = 0
        for directory in root.iterdir():
            stun.require(directory.is_dir() and re.fullmatch(r"run-[0-9a-f]{32}", directory.name), "unknown updater storage entry")
            self.rb.secure_path(directory, directory=True)
            size = 0
            for item in directory.rglob("*"):
                self.rb.secure_path(item, directory=item.is_dir())
                if item.is_file(): size += item.stat().st_size
            total += size; runs.append((directory.stat().st_mtime, directory, size))
        retained = len(runs)
        # Reserve one max-size attempt rather than fail after disk is exhausted.
        for _, directory, size in sorted(runs):
            if directory.name in protected: continue
            if retained <= self.settings["retain_runs"] and total + reserve <= self.settings["max_disk_bytes"]: continue
            stun.require(directory.resolve().parent == root.resolve(), "prune confinement")
            shutil.rmtree(directory); retained -= 1; total -= size
        stun.require(total + reserve <= self.settings["max_disk_bytes"], "storage cap reached; live evidence retained")
        free = shutil.disk_usage(root).free
        stun.require(free >= reserve * 2, "insufficient free disk reserve")

    def sized_attempt_budget(self):
        return self.settings["query_count"] * self.policy["max_response_bytes"] * 3 + 1024 * 1024


def relative_file(root, value):
    stun.require(isinstance(value, str) and value and not value.startswith("/") and "\\" not in value and ":" not in value and all(re.fullmatch(r"[A-Za-z0-9_.-]+", p) and p not in {".", ".."} for p in value.split("/")), "unsafe input relative path")
    target = Path(root).joinpath(*value.split("/"))
    stun.require(target.resolve().is_relative_to(Path(root).resolve()), "input path escaped approved root")
    return target


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", required=True); p.add_argument("--config-sha256", required=True)
    p.add_argument("command", choices=("run", "dry-run", "status", "health"))
    a = p.parse_args(argv)
    try:
        service = UpdateService(LinuxBackend(a.config, a.config_sha256))
        result = service.run(a.command == "dry-run") if a.command in {"run", "dry-run"} else getattr(service, a.command)()
        failed = (a.command == "health" and not result["healthy"]) or (a.command == "run" and (result["status"].startswith("refresh_failed") or result["status"] in {"clock_regression_degraded", "rate_limited", "stale_protected"} or result.get("scheduler_status") in {"short_ttl_unserviceable", "expired_stun_gap"}))
        print(json.dumps(result, sort_keys=True), file=sys.stderr if failed else sys.stdout)
        return 1 if failed else 0
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "updater_rejected_or_degraded", "error": str(exc)[:512]}), file=sys.stderr); return 2


if __name__ == "__main__":
    raise SystemExit(main())
