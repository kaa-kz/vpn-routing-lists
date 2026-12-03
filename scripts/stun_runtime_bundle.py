#!/usr/bin/env python3
"""Prepare offline, source-replayed STUN transactions; never execute nft/systemd.

A bundle is evidence for a future qualified runtime, not an installer. All paths
in a pinned recipe are workspace-relative. New candidates are always fresh;
an explicitly bounded prior-LKG enforcement grace never changes source TTL.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path, PurePosixPath
import re
import shutil
import uuid

import stun_endpoints as stun

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.3.0"
MAX_BYTES = 16 * 1024 * 1024
FILES = {"policy.nft", "rollback.nft", "endpoints.json", "manifest.json", "SHA256SUMS"}
DELETE = b"delete table inet vpn_stun_endpoints\n"


def checked_bytes(path, limit=MAX_BYTES):
    path = Path(path)
    stun.require(path.is_file() and not path.is_symlink(), "missing or symlink input")
    stun.require(path.stat().st_size <= limit, "input exceeds byte limit")
    return path.read_bytes()


def relative_path(value, artifact_root=None):
    root = Path(artifact_root).resolve() if artifact_root else ROOT
    stun.require(isinstance(value, str) and value and "\\" not in value and ":" not in value and "\0" not in value, "invalid recipe path")
    part = PurePosixPath(value)
    stun.require(not part.is_absolute() and all(x not in {"", "..", "."} and x == x.rstrip(" .") for x in value.split("/")), "unsafe recipe path")
    target = root.joinpath(*part.parts)
    for parent in [target, *target.parents]:
        if parent == root:
            break
        stun.require(not parent.is_symlink() and not (hasattr(parent, "is_junction") and parent.is_junction()), "symlink recipe path")
    stun.require(target.resolve().is_relative_to(root), "recipe path escaped workspace")
    return target


def pinned_json(path, expected):
    raw = checked_bytes(path)
    stun.require(isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{64}", expected), "invalid reviewed hash")
    stun.require(stun.digest(raw) == expected, "reviewed hash mismatch")
    return json.loads(raw)


def verify_recipe(recipe_path, recipe_hash, now, artifact_root=None, allow_prior_grace=False, replay_root=None):
    root = Path(artifact_root).resolve() if artifact_root else ROOT
    recipe = pinned_json(recipe_path, recipe_hash)
    required = {"schema", "candidate", "manifest_sha256", "catalog", "policy", "snapshot", "domains", "allow"}
    optional = {"previous_snapshot", "history"}
    stun.require(set(recipe) >= required and set(recipe) <= required | optional, "recipe fields mismatch")
    stun.require(recipe["schema"] == "vpn-stun-bundle-recipe/v1", "recipe schema")
    paths = {key: relative_path(recipe[key], root) for key in required - {"schema", "manifest_sha256"}}
    for key, path in paths.items():
        if key != "candidate":
            checked_bytes(path)
    candidate = paths["candidate"]
    stun.require(candidate.is_dir() and {p.name for p in candidate.iterdir()} == FILES, "unexpected candidate files")
    original = {name: checked_bytes(candidate / name) for name in FILES}
    manifest = pinned_json(candidate / "manifest.json", recipe["manifest_sha256"])
    catalog, policy = stun.load_config(paths["catalog"], paths["policy"])
    stun.require(manifest.get("server_id") == policy["server_id"] and manifest.get("freshness") == "fresh_at_compile", "only fresh configured candidate accepted")
    stun.require(manifest.get("compiler_version") == stun.VERSION, "compiler version mismatch; rebuild candidate")
    stun.require(not manifest.get("lkg_snapshot_sha256"), "LKG candidate is not activation evidence")
    clock = stun.instant(now)
    stun.require(stun.instant(manifest["evaluated_at"]) <= clock, "candidate evaluated in future")
    # Replaying at its genuine recorded evaluation time proves reproducibility;
    # actual freshness is independently required below at the caller's NOW.
    temporary_root = stun.workspace_output(replay_root, root) if replay_root is not None else root / ".tmp"
    stun.require(not temporary_root.is_symlink() and not (hasattr(temporary_root, "is_junction") and temporary_root.is_junction()), "unsafe temporary root")
    temporary_root.mkdir(parents=True, exist_ok=True)
    replay = temporary_root / ("stun-replay-" + uuid.uuid4().hex)
    extras = {}
    for field, argument, hash_field in (("previous_snapshot", "previous_path", "previous_snapshot_sha256"), ("history", "history_path", "history_manifest_sha256")):
        if recipe.get(field) is not None:
            extras[argument] = relative_path(recipe[field], root)
            extras["previous_reviewed_sha256" if field == "previous_snapshot" else "history_reviewed_sha256"] = manifest.get(hash_field)
        else:
            stun.require(not manifest.get(hash_field), "recipe omits required history input")
    try:
        stun.compile_candidate(paths["catalog"], paths["policy"], paths["snapshot"], manifest["snapshot_sha256"], paths["domains"], paths["allow"], replay, now=manifest["evaluated_at"], artifact_root=root, **extras)
        for name, raw in original.items():
            stun.require(checked_bytes(replay / name) == raw, "candidate does not match replayed source: " + name)
    finally:
        if replay.exists():
            stun.require(replay.resolve().parent == temporary_root.resolve(), "cleanup confinement")
            shutil.rmtree(replay)
    endpoints = json.loads(original["endpoints.json"])
    catalog, policy = stun.load_config(paths["catalog"], paths["policy"])
    snapshot = stun.read_json(paths["snapshot"])
    actual_records = stun.snapshot_records(snapshot, manifest["catalog_sha256"], manifest["policy_sha256"], policy, clock)
    age_deadlines = [stun.instant(snapshot["created_at"]) + policy["max_snapshot_age_seconds"]]
    age_deadlines.extend(stun.instant(obs["observed_at"]) + policy["max_snapshot_age_seconds"] for obs in actual_records.values())
    history = stun.reviewed_history(extras.get("history_path"), extras.get("history_reviewed_sha256"), extras.get("previous_path"), extras.get("previous_reviewed_sha256"), stun.instant(snapshot["created_at"]), manifest["catalog_sha256"], manifest["policy_sha256"], policy, clock, artifact_root=root)
    for item in history:
        age_deadlines.append(stun.instant(item["created_at"]) + policy["max_snapshot_age_seconds"])
        age_deadlines.extend(stun.instant(obs["observed_at"]) + policy["max_snapshot_age_seconds"] for obs in item["observations"].values())
    deadline = min([x["expires_at_epoch"] for x in endpoints] + age_deadlines)
    age_deadline = min(age_deadlines)
    grace = policy.get("stale_grace_seconds", 0)
    stun.require(type(grace) is int and 0 <= grace <= 30, "invalid bounded stale grace")
    enforcement_deadline = min(deadline + grace, age_deadline)
    if policy.get("qualification_expires_at") is not None:
        lease = policy["qualification_expires_at"]
        stun.require(type(lease) in (int, float) and math.isfinite(lease), "invalid namespace lease")
        enforcement_deadline = min(enforcement_deadline, lease)
    stun.require(allow_prior_grace or clock < deadline, "candidate expired at bundle preparation")
    stun.require(clock < enforcement_deadline, "prior enforcement grace expired" if allow_prior_grace else "candidate enforcement deadline expired")
    # Existing static sets have no per-element timeout: require refresh before
    # the earliest retained tuple expires, not merely the newest observation.
    return {"recipe_sha256": recipe_hash, "manifest_sha256": recipe["manifest_sha256"], "nft": original["policy.nft"], "deadline": deadline, "enforcement_deadline": enforcement_deadline, "age_deadline": age_deadline, "manifest": manifest, "policy": policy}


def build(recipe_path, recipe_hash, output, now=None, previous_recipe=None, previous_hash=None, artifact_root=None):
    now = now or stun.utc_now()
    target = stun.workspace_output(output, artifact_root)
    stun.require(not target.exists(), "bundle output already exists")
    replay_root = None
    if artifact_root is not None:
        # Both replays belong to the NEW attempt, including the prior recipe's
        # replay. SIGKILL leftovers are then included in updater byte accounting
        # and whole-run pruning; never accumulate inside a protected old run.
        attempt = stun.workspace_output(target.parent, artifact_root)
        stun.require(attempt == Path(recipe_path).resolve().parent, "server bundle output must share current attempt recipe directory")
        replay_root = attempt / ".replays"
    current = verify_recipe(recipe_path, recipe_hash, now, artifact_root, replay_root=replay_root)
    delete = ("delete table inet " + current["policy"]["table"] + "\n").encode()
    prior = None
    if previous_recipe is not None:
        prior = verify_recipe(previous_recipe, previous_hash, now, artifact_root, allow_prior_grace=True, replay_root=replay_root)
        stun.require(stun.instant(prior["manifest"]["evaluated_at"]) <= stun.instant(current["manifest"]["evaluated_at"]), "previous candidate newer than current")
        for key in ("catalog_sha256", "policy_sha256", "domains_sha256", "allow_sha256"):
            stun.require(prior["manifest"][key] == current["manifest"][key], "policy drift requires a separate migration")
    else:
        stun.require(previous_hash is None, "previous hash without recipe")
    files = {"initial.nft": current["nft"], "rollback-initial.nft": delete,
             "check-initial-roundtrip.nft": current["nft"] + delete}
    if prior:
        files.update({"update.nft": delete + current["nft"],
                      "rollback-update.nft": delete + prior["nft"],
                      "check-update-roundtrip.nft": prior["nft"] + delete + current["nft"] + delete + prior["nft"] + delete})
    contract = {
        "schema": "vpn-stun-transaction-bundle/v1", "version": VERSION,
        "server_id": current["policy"]["server_id"], "table": "inet " + current["policy"]["table"],
        "stage": "offline_prepared", "deployable": False, "applied": False,
        "prepared_at": now, "current_recipe_sha256": current["recipe_sha256"],
        "current_manifest_sha256": current["manifest_sha256"],
        "previous_recipe_sha256": prior["recipe_sha256"] if prior else None,
        "previous_manifest_sha256": prior["manifest_sha256"] if prior else None,
        "current_deadline_epoch": current["deadline"],
        "previous_deadline_epoch": prior["deadline"] if prior else None,
        "current_enforcement_deadline_epoch": current["enforcement_deadline"],
        "previous_enforcement_deadline_epoch": prior["enforcement_deadline"] if prior else None,
        "current_evidence_age_deadline_epoch": current["age_deadline"],
        "previous_evidence_age_deadline_epoch": prior["age_deadline"] if prior else None,
        "apply_and_rollback_deadline_epoch": min(current["deadline"], current["enforcement_deadline"], prior["enforcement_deadline"] if prior else current["enforcement_deadline"]),
        "file_sha256": {name: stun.digest(raw) for name, raw in files.items()},
        "initial_precondition": "Exact table absent; no other ownership adopted.",
        "update_precondition": "Runtime root-owned marker and exact semantic live-table fingerprint match previous bundle; counters excluded, handles excluded, rules/order/sets included.",
        "runtime_required": [
            "Identity/topology, root-owned non-symlink payload/state and hash/freshness checks immediately before use.",
            "One flock serializes apply/commit/rollback; generation token prevents late rollback deleting newer policy.",
            "Arm and verify independent rollback before atomic nft -f; native nft -c must pass for actual live starting state.",
            "Commit only after actual traffic checks; do not treat successful nft loading as application acceptance.",
            "Persistent boot must not restore expired policy; renewal and expiry behavior must be explicitly implemented and tested.",
            "No installer, automatic refresher, ownership inspector, timer or systemd unit is supplied by this offline tool."
        ],
        "expiry_contract": "New candidate activation/commit requires genuine freshness and a future enforcement deadline. Only an already committed prior LKG may remain or be rolled back within explicit configured grace (0..30s), bounded by evidence age and namespace lease. Fresh TTL/deadline never changes. Stale protection is unhealthy and warned; clock/boot/corruption gates deny grace. At hard enforcement expiry remove only the known owned layer and report the STUN gap.",
        "syntax_check": "Run nft -c -f check-*-roundtrip.nft only when owned table absent. These are dry-run fixtures, never nft -f payloads."
    }
    files["activation-contract.json"] = stun.encoded(contract)
    files["SHA256SUMS"] = "".join(f"{stun.digest(raw)}  {name}\n" for name, raw in sorted(files.items())).encode("ascii")
    target.mkdir(parents=True, exist_ok=False)
    for name, raw in files.items():
        stun.immutable_file(target / name, raw)
    return {"bundle": str(target), "mode": "initial_and_update" if prior else "initial_only", "deployable": False, "contract_sha256": stun.digest(files["activation-contract.json"])}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("recipe", "reviewed-sha256", "output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--previous-recipe"); parser.add_argument("--previous-reviewed-sha256")
    parser.add_argument("--now")
    args = parser.parse_args(argv)
    try:
        result = build(args.recipe, args.reviewed_sha256, args.output, args.now, args.previous_recipe, args.previous_reviewed_sha256)
        print(json.dumps(result, sort_keys=True)); return 0
    except (ValueError, KeyError, TypeError, OSError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)})); return 2


if __name__ == "__main__":
    raise SystemExit(main())
