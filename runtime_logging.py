#!/opt/homebrew/bin/python3
from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

def _workspace_root() -> Path:
    configured = os.getenv("VULNPILOT_WORKSPACE") or os.getenv("OPENCLAW_WORKSPACE")
    if configured:
        return Path(configured).expanduser().resolve()
    return Path(__file__).resolve().parent


DEFAULT_WORKSPACE = _workspace_root()
RETENTION_DAYS = 7
PRUNE_MIN_INTERVAL_SECONDS = 3600
SPECIAL_LOG_FILE_LIMITS = {
    "_boards": 16,
    "_suggestions": 48,
    "_briefs": 24,
}
SUGGESTION_SCHEMA_VERSION = 2
SUGGESTION_CATEGORIES = {"throughput", "focus", "accuracy", "autonomy", "handoff_quality"}
SUGGESTION_LEVELS = {"low", "medium", "high"}
STRUCTURED_DECISION_VALUES = {"noop", "deferred", "skipped", "handoff"}
GAP_BUCKET_ORDER = (
    "history_mapping_gap",
    "capability_gap",
    "proof_gap",
)
STAGE_RUNTIME_FINISH_OPTIONAL_KEYS = ("stage", "attempt_number", "entered_at", "trigger_source", "last_transition")
STAGE_RUNTIME_FINISH_DIAGNOSTIC_KEYS = (
    "attempt_id",
    "lease_id",
    "heartbeat_at",
    "progress_seq",
    "lease_status",
    "completion_token",
    "previous_completion_token",
)
STAGE_RECEIPT_COVERAGE_FAMILIES = ("stage_receipt",)
STAGE_RECEIPT_TEMPLATE_FAMILIES = ("fallback.stage_receipt",)
ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES = (
    "entity_identity_contract",
    "stable_entity_handoff",
)
ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES = (
    "fallback.entity_identity_contract",
    "fallback.stable_entity_handoff",
)
STAGE_RECEIPT_BRIDGE_FINGERPRINTS = (
    "4ef7f93862af2964",
    "ac4ee74d4e8e5594",
    "0432c5b4912086e8",
    "47995a03b95007b3",
    "6c5d960a414a3b78",
)
RECEIPT_HANDOFF_CONTRACT_KIND = "receipt_handoff_contract"
RECEIPT_HANDOFF_OPTIONAL_KEYS = (
    "receipt_id",
    "evidence_hash",
    "input_watermark",
    "stable_since",
    "baseline_receipt_id",
    "baseline_receipt_path",
    "baseline_receipt_kind",
    "baseline_stage",
    "baseline_evidence_hash",
    "baseline_receipt_relation",
    "baseline_reuse_strategy",
    "artifact_key",
    "restart_stage",
    "blocking_key",
    "dependency_name",
    "next_eligible_at",
    "retry_after_seconds",
    "wake_source",
    "watchdog_repair_policy",
    RECEIPT_HANDOFF_CONTRACT_KIND,
)
STAGE_RECEIPT_OPTIONAL_KEYS = (
    "schema_version",
    "receipt_kind",
    "snapshot_kind",
    "run_id",
    "repo",
    "stage",
    "schedulable_contract",
    "artifact_key",
    "next_stage",
    "restart_stage",
    "stage_transition_target",
    "stage_transition_ready",
    "input_watermark",
    "consumed_through",
    "queue_exhausted",
    "blocking_key",
    "dependency_name",
    "next_eligible_at",
    "retry_after_seconds",
    "wake_source",
    "watchdog_repair_policy",
    "confirmed_artifact_name",
    "confirmed_artifact_path",
    "confirmed_artifact_kind",
    "confirmed_artifact_payload",
    "confirmed_pass_object",
    "consumed_inputs",
    "consumed_input",
    "evidence_path_summary",
    "evidence_paths",
    "deterministic_override",
    "downstream_conclusion_field",
    "next_stage_conclusion_field",
    "lineage",
    "lineage_mode",
    "lineage_parent_stage",
    "lineage_parent_receipt_path",
    "lineage_parent_completion_token",
    "entity_identity_contract",
    "entity_identity",
    "entity_id",
    "entity_kind",
    "external_id",
    "external_ids",
    "upstream_receipt_path",
    "stage_receipt_path",
    "source_path",
    "source_kind",
    "fallback_origin",
    *RECEIPT_HANDOFF_OPTIONAL_KEYS,
)
SCHEDULABLE_CONTRACT_KIND = "stage_schedulable_contract"
SCHEDULABLE_CONTRACT_OPTIONAL_KEYS = (
    "contract_kind",
    "stage",
    "artifact_key",
    "next_stage",
    "restart_stage",
    "input_watermark",
    "consumed_through",
    "queue_exhausted",
    "blocking_key",
    "dependency_name",
    "next_eligible_at",
    "retry_after_seconds",
    "wake_source",
    "watchdog_repair_policy",
)
SCHEDULABLE_CONTRACT_TEMPLATE_FAMILIES = (f"fallback.{SCHEDULABLE_CONTRACT_KIND}",)
SCHEDULABLE_CONTRACT_NESTED_SOURCE_KEYS = (
    "stage_receipt",
    "failure_receipt",
    RECEIPT_HANDOFF_CONTRACT_KIND,
    "next_eligible_contract",
    "confirmed_pass_object",
    "deterministic_override",
    "confirmed_artifact_payload",
    "stage_runtime_contract",
    "lineage",
    "wake_contract",
    "watchdog_receipt_contract",
    "source_payload",
)
STAGE_OUTPUT_SCHEDULABLE_TOP_LEVEL_KEYS = (
    "artifact_key",
    "next_stage",
    "restart_stage",
    "input_watermark",
    "consumed_through",
    "queue_exhausted",
    "blocking_key",
    "dependency_name",
    "next_eligible_at",
    "retry_after_seconds",
    "wake_source",
    "watchdog_repair_policy",
)
STAGE_RECEIPT_RESOLUTION_COVERAGE_ALIASES = (
    *STAGE_RECEIPT_COVERAGE_FAMILIES,
    SCHEDULABLE_CONTRACT_KIND,
)
STAGE_RECEIPT_RESOLUTION_TEMPLATE_ALIASES = (
    *STAGE_RECEIPT_TEMPLATE_FAMILIES,
    *SCHEDULABLE_CONTRACT_TEMPLATE_FAMILIES,
)
FAILURE_RECEIPT_COVERAGE_FAMILIES = ("failure_receipt",)
FAILURE_RECEIPT_TEMPLATE_FAMILIES = ("fallback.failure_receipt",)
FAILURE_RECEIPT_BRIDGE_FINGERPRINTS = ("7edb6371718790bb",)
FAILURE_RECEIPT_LEGACY_COVERAGE_ALIASES = (
    "failure_contract",
    "watchdog_failure_receipt_contract",
)
FAILURE_RECEIPT_LEGACY_TEMPLATE_ALIASES = (
    "fallback.failure_contract",
    "fallback.watchdog_failure_receipt_contract",
)
FAILURE_RECEIPT_RESOLUTION_COVERAGE_ALIASES = (
    *FAILURE_RECEIPT_COVERAGE_FAMILIES,
    *FAILURE_RECEIPT_LEGACY_COVERAGE_ALIASES,
)
FAILURE_RECEIPT_RESOLUTION_TEMPLATE_ALIASES = (
    *FAILURE_RECEIPT_TEMPLATE_FAMILIES,
    *FAILURE_RECEIPT_LEGACY_TEMPLATE_ALIASES,
)
WATCHDOG_LOCK_WAIT_CONTEXT_COVERAGE_FAMILIES = (
    "watchdog_lock_wait_context",
    "watchdog_lock_wait_receipt",
)
WATCHDOG_LOCK_WAIT_CONTEXT_TEMPLATE_FAMILIES = (
    "fallback.watchdog_lock_wait_context",
    "fallback.watchdog_lock_wait_receipt",
)
WATCHDOG_LOCK_WAIT_CONTEXT_RESOLUTION_COVERAGE_ALIASES = (
    *WATCHDOG_LOCK_WAIT_CONTEXT_COVERAGE_FAMILIES,
    "tick_wake_contract",
)
WATCHDOG_LOCK_WAIT_CONTEXT_RESOLUTION_TEMPLATE_ALIASES = (
    *WATCHDOG_LOCK_WAIT_CONTEXT_TEMPLATE_FAMILIES,
    "fallback.tick_wake_contract",
)
WATCHDOG_PIPELINE_REPAIR_RECEIPT_COVERAGE_FAMILIES = (
    "watchdog_pipeline_repair_receipt",
    "pipeline_repair_receipt",
)
WATCHDOG_PIPELINE_REPAIR_RECEIPT_TEMPLATE_FAMILIES = (
    "fallback.watchdog_pipeline_repair_receipt",
    "fallback.pipeline_repair_receipt",
)
WATCHDOG_PIPELINE_REPAIR_RECEIPT_RESOLUTION_COVERAGE_ALIASES = (
    *WATCHDOG_PIPELINE_REPAIR_RECEIPT_COVERAGE_FAMILIES,
    "tick_wake_contract",
)
WATCHDOG_PIPELINE_REPAIR_RECEIPT_RESOLUTION_TEMPLATE_ALIASES = (
    *WATCHDOG_PIPELINE_REPAIR_RECEIPT_TEMPLATE_FAMILIES,
    "fallback.tick_wake_contract",
)
TICK_WAKE_CONTRACT_BRIDGE_FINGERPRINTS = ("fd06a9112a8c2855",)
FAILURE_RECEIPT_OPTIONAL_KEYS = (
    "schema_version",
    "receipt_kind",
    "snapshot_kind",
    "run_id",
    "repo",
    "stage",
    "decision",
    "outcome",
    "reason_code",
    "decision_reason",
    "failure_reason",
    "failure_mode",
    "failure_class",
    "failure_family",
    "watchdog_repair_policy",
    "local_verdict",
    "next_action",
    "repairable",
    "issue_key",
    "restart_stage",
    "repair_note",
    "schedulable_contract",
    "artifact_key",
    "blocking_key",
    "dependency_name",
    "next_eligible_at",
    "retry_after_seconds",
    "skip_reason_family",
    "wake_source",
    "wake_contract",
    "timeout_seconds",
    "stdout_tail",
    "stderr_tail",
    "raw_output_tail",
    "artifact_paths",
    "artifact_sources",
    "canonical_artifact_sources",
    "critical_artifact_path",
    "evidence_path_summary",
    "evidence_paths",
    "lineage",
    "lineage_mode",
    "lineage_parent_stage",
    "lineage_parent_receipt_path",
    "lineage_parent_completion_token",
    "entity_identity_contract",
    "entity_identity",
    "entity_id",
    "entity_kind",
    "external_id",
    "external_ids",
    "upstream_receipt_path",
    "failure_signature",
    "watchdog_consumption_priority",
    "watchdog_receipt_contract",
    "source_payload",
    "failure_receipt_path",
    "source_path",
    "source_kind",
    "fallback_origin",
    *RECEIPT_HANDOFF_OPTIONAL_KEYS,
)
TARGET_COLLECTION_NO_CHANGE_BRIDGE_FINGERPRINTS = (
    "b0b6e27fef3b9513",
    "d548b2e0d8da8920",
    "74b8d10816fe282b",
    "6278072ad9388725",
    "7cc48ae746c30a1f",
    "7201ac5f387bca89",
    "84c8b65fc93fb7ba",
    "006c7023358f9b90",
    "7ffe6c359727c120",
)
TICK_RUN_ADVANCED_RECEIPT_BRIDGE_FINGERPRINTS = (
    "b8ed2bc228a172c6",
    "da4699a724ae074b",
    "49b737fa80a06ad8",
    "73f642055915c332",
    "2a08d05e96cf8213",
    "c3b5415fc3ed1fb6",
    "5236be9df7040fbf",
)
TICK_RUN_ADVANCED_RECEIPT_HISTORY_BRIDGE_COVERAGE_ALIASES = ("tick_run_advanced_history_bridge",)
TICK_RUN_ADVANCED_RECEIPT_HISTORY_BRIDGE_TEMPLATE_ALIASES = ("fallback.tick_run_advanced_history_bridge",)
TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_FAMILY_ALIASES = ("tick_run_advanced_receipt_capability",)
TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_FAMILY_TEMPLATE_ALIASES = (
    "fallback.tick_run_advanced_receipt_capability",
)
TICK_RUN_ADVANCED_RECEIPT_COVERAGE_FAMILIES = (
    "tick_run_advanced_receipt",
    *TICK_RUN_ADVANCED_RECEIPT_HISTORY_BRIDGE_COVERAGE_ALIASES,
    *TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_FAMILY_ALIASES,
)
TICK_RUN_ADVANCED_RECEIPT_TEMPLATE_FAMILIES = (
    "fallback.tick_run_advanced_receipt",
    *TICK_RUN_ADVANCED_RECEIPT_HISTORY_BRIDGE_TEMPLATE_ALIASES,
    *TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_FAMILY_TEMPLATE_ALIASES,
)
TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_ALIASES = ("build_tick_run_advanced_receipt",)
TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_TEMPLATE_ALIASES = ("fallback.build_tick_run_advanced_receipt",)
TICK_RUN_ADVANCED_RECEIPT_LEGACY_COVERAGE_ALIASES = (
    *TICK_RUN_ADVANCED_RECEIPT_HISTORY_BRIDGE_COVERAGE_ALIASES,
    *TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_ALIASES,
)
TICK_RUN_ADVANCED_RECEIPT_LEGACY_TEMPLATE_ALIASES = (
    *TICK_RUN_ADVANCED_RECEIPT_HISTORY_BRIDGE_TEMPLATE_ALIASES,
    *TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_TEMPLATE_ALIASES,
)
TICK_RUN_ADVANCED_RECEIPT_RESOLUTION_COVERAGE_ALIASES = (
    *TICK_RUN_ADVANCED_RECEIPT_COVERAGE_FAMILIES,
    *TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_ALIASES,
)
TICK_RUN_ADVANCED_RECEIPT_RESOLUTION_TEMPLATE_ALIASES = (
    *TICK_RUN_ADVANCED_RECEIPT_TEMPLATE_FAMILIES,
    *TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_TEMPLATE_ALIASES,
)
STAGE_RUNTIME_DIAGNOSTIC_BRIDGE_FINGERPRINTS = (
    "b8e56af84e540c43",
    "509c5b34f432b49c",
    "9391cd9606e289aa",
    "33948b067fa3c9c4",
    "5aaf9c8ec6638c55",
    "650a7b3f30e95dee",
)
SELF_ITERATE_START_CONTRACT_BRIDGE_FINGERPRINTS = (
    "5e6253e4afb5e79c",
    "c9b91eb434e69235",
)
SELF_ITERATE_REPORT_DECISION_CONTRACT_BRIDGE_FINGERPRINTS = (
    "d79f5864610633e3",
)
SELF_ITERATE_EXECUTE_NOOP_BRIDGE_FINGERPRINTS = (
    "2e9d07d2099d7561",
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_FINGERPRINTS = (
    "a523b80585dc752f",
    "ce490dd010b61a31",
    "acf684348da17a1c",
)
SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_BRIDGE_FINGERPRINTS = (
    "e4187e43ff9bdb7f",
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_RESOLVER_COVERAGE_ALIASES = (
    "self_iterate_stage_artifact_resolver",
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_RESOLVER_TEMPLATE_ALIASES = (
    "fallback.self_iterate_stage_artifact_resolver",
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_SOURCE_COVERAGE_ALIASES = (
    "self_iterate_artifact_source_annotation",
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_SOURCE_TEMPLATE_ALIASES = (
    "fallback.self_iterate_artifact_source_annotation",
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_LINEAGE_COVERAGE_ALIASES = (
    "self_iterate_receipt_lineage_handoff",
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_LINEAGE_TEMPLATE_ALIASES = (
    "fallback.self_iterate_receipt_lineage_handoff",
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_BRIDGE_COVERAGE_ALIASES = (
    *SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_RESOLVER_COVERAGE_ALIASES,
    *SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_SOURCE_COVERAGE_ALIASES,
    *SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_LINEAGE_COVERAGE_ALIASES,
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_BRIDGE_TEMPLATE_ALIASES = (
    *SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_RESOLVER_TEMPLATE_ALIASES,
    *SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_SOURCE_TEMPLATE_ALIASES,
    *SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_LINEAGE_TEMPLATE_ALIASES,
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES = (
    "self_iterate_stage_artifact_contract",
    *SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_BRIDGE_COVERAGE_ALIASES,
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_TEMPLATE_FAMILIES = (
    "fallback.self_iterate_stage_artifact_contract",
    *SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_BRIDGE_TEMPLATE_ALIASES,
)
SELF_ITERATE_COLLECT_SUMMARY_KIND = "self_iterate_collect_incremental_summary"
SELF_ITERATE_COLLECT_SUMMARY_VERSION = 1
SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_COVERAGE_FAMILIES = (
    SELF_ITERATE_COLLECT_SUMMARY_KIND,
)
SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_TEMPLATE_FAMILIES = (
    f"fallback.{SELF_ITERATE_COLLECT_SUMMARY_KIND}",
)
SHARED_VERDICT_RECEIPT_BRIDGE_FINGERPRINTS = (
    "216ecbf243b71524",
    "574af1a0c7713078",
    "352c096b7212a86e",
    "98e1c2fe695c51b9",
    "a2aa807e7c423cb5",
    "7097a34b125ad91c",
)
SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES = (
    "shared_verdict_receipt",
    "shared_observation_envelope",
)
SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES = (
    "fallback.shared_verdict_receipt",
    "fallback.shared_observation_envelope",
)
RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_COVERAGE_KEY = "receipt_driven_single_flight_handoff"
RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_TEMPLATE_ID = (
    f"fallback.{RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_COVERAGE_KEY}"
)
RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_BRIDGE_FINGERPRINTS = (
    "5be985abfd7600c1",
    "4e65eebbfe118766",
    "e2d006d60270eb81",
)
STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_COVERAGE_KEY = "structured_receipt_default_fact_source"
STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_TEMPLATE_ID = (
    f"fallback.{STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_COVERAGE_KEY}"
)
STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_BRIDGE_FINGERPRINTS = (
    "f4931c21f6d331aa",
    "d0d70a855baae9c9",
    "b9b8d8126a837310",
    "5da56d20c5866fc6",
    "0be47cab2ace6ff2",
)
RECEIPT_PRIMARY_BINDING_CAPABILITY_COVERAGE_ALIASES = (
    STAGE_RECEIPT_COVERAGE_FAMILIES[0],
    SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[0],
    SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES[0],
)
RECEIPT_PRIMARY_BINDING_CAPABILITY_TEMPLATE_ALIASES = (
    STAGE_RECEIPT_TEMPLATE_FAMILIES[0],
    SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES[0],
    SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_TEMPLATE_FAMILIES[0],
)
RECEIPT_PRIMARY_BINDING_RESOLUTION_COVERAGE_ALIASES = (
    STAGE_RECEIPT_COVERAGE_FAMILIES[0],
    SCHEDULABLE_CONTRACT_KIND,
    SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[0],
    SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[1],
    SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES[0],
    *SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_BRIDGE_COVERAGE_ALIASES,
)
RECEIPT_PRIMARY_BINDING_RESOLUTION_TEMPLATE_ALIASES = (
    STAGE_RECEIPT_TEMPLATE_FAMILIES[0],
    SCHEDULABLE_CONTRACT_TEMPLATE_FAMILIES[0],
    SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES[0],
    SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES[1],
    SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_TEMPLATE_FAMILIES[0],
    *SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_BRIDGE_TEMPLATE_ALIASES,
)
RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_RESOLUTION_COVERAGE_ALIASES = (
    RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_COVERAGE_KEY,
    *RECEIPT_PRIMARY_BINDING_RESOLUTION_COVERAGE_ALIASES,
)
RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_RESOLUTION_TEMPLATE_ALIASES = (
    RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_TEMPLATE_ID,
    *RECEIPT_PRIMARY_BINDING_RESOLUTION_TEMPLATE_ALIASES,
)
STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_RESOLUTION_COVERAGE_ALIASES = (
    STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_COVERAGE_KEY,
    *RECEIPT_PRIMARY_BINDING_RESOLUTION_COVERAGE_ALIASES,
)
STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_RESOLUTION_TEMPLATE_ALIASES = (
    STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_TEMPLATE_ID,
    *RECEIPT_PRIMARY_BINDING_RESOLUTION_TEMPLATE_ALIASES,
)
SHARED_FAILURE_ORIGINS = (
    "none",
    "client_constraint",
    "tool_constraint",
    "port_policy",
    "parse_failure",
    "dependency_capacity",
    "server_failure",
    "unknown",
)
SHARED_BLOCKING_LEVELS = ("none", "soft", "hard")
SHARED_HARD_BLOCKING_FAILURE_ORIGINS = {
    "client_constraint",
    "tool_constraint",
    "port_policy",
    "dependency_capacity",
}
SHARED_SOFT_BLOCKING_FAILURE_ORIGINS = {
    "parse_failure",
    "server_failure",
}
SHARED_FAILURE_ORIGIN_TOKEN_ALIASES = {
    "client_constraint": (
        "client_constraint",
        "client blocked",
        "client_blocked",
        "client error",
        "client_error",
        "forbidden by client",
    ),
    "tool_constraint": (
        "tool_constraint",
        "codex_unavailable",
        "tool_unavailable",
        "tool unavailable",
        "invalid_output",
        "missing_symbol",
        "sandbox blocked",
    ),
    "port_policy": (
        "port_policy",
        "blocked_port",
        "port blocked",
        "port not allowed",
        "egress denied",
    ),
    "dependency_capacity": (
        "dependency_capacity",
        "dependency_capacity_blocked",
        "quota exceeded",
        "rate limit",
        "capacity blocked",
    ),
    "server_failure": (
        "server_failure",
        "server error",
        "upstream 5xx",
        "backend failure",
    ),
}
SHARED_PROBE_CONFIDENCE_DEFAULTS = {
    "browser": 0.88,
    "http": 0.84,
    "reprove": 0.95,
    "shared_verdict": 0.72,
}
SHARED_FAILURE_ORIGIN_CONFIDENCE_CAPS = {
    "client_constraint": 0.25,
    "tool_constraint": 0.2,
    "port_policy": 0.25,
    "parse_failure": 0.18,
    "dependency_capacity": 0.15,
    "server_failure": 0.35,
    "unknown": 0.5,
}
REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES = (
    "reprove_structured_poc_handoff",
)
REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES = (
    "fallback.reprove_structured_poc_handoff",
)
REPROVE_STRUCTURED_POC_HANDOFF_BRIDGE_FINGERPRINTS = (
    "2e5641664bd91428",
)
SHARED_VERDICT_HINT_TOKENS = (
    "shared verdict",
    "shared_verdict_receipt",
    "shared observation envelope",
    "shared_observation_envelope",
    "多证据裁决",
    "observation envelope",
    "observation_producers",
    "stage_transition_target",
    "failure_origin",
    "confidence_weight",
)
SHARED_VERDICT_STRONG_HINT_TOKENS = (
    "shared verdict",
    "shared_verdict_receipt",
    "shared observation envelope",
    "shared_observation_envelope",
    "多证据裁决",
    "同窗证据裁决",
    "多探针证据裁决",
    "统一多探针判定",
    "统一证据裁决",
    "阶段验收为同窗多证据裁决",
)
SHARED_VERDICT_SUPPORTING_HINT_TOKENS = (
    "observation envelope",
    "shared_observation_envelope",
    "shared_observation_envelope_path",
    "observation_envelope_kind",
    "observation_producers",
    "observation_summary",
    "focus_observation",
    "observation_window",
    "stage_transition_target",
    "redirect_chain",
    "status_family",
    "observed_state",
    "conflict_reason",
    "failure_origin",
    "confidence_weight",
)
CANCEL_RECEIPT_COVERAGE_FAMILIES = ("cancel_receipt", "cancel_terminal_snapshot")
CANCEL_RECEIPT_TEMPLATE_FAMILIES = ("fallback.cancel_receipt", "fallback.cancel_terminal_snapshot")
CANCEL_RECEIPT_BRIDGE_FINGERPRINTS = ("f21fb86f7570925a",)
CANCEL_RECEIPT_HINT_TOKENS = (
    "保留快速取消",
    "快速取消",
    "取消终态快照",
    "cancel receipt",
    "cancel_receipt",
    "cancel terminal snapshot",
    "cancel_terminal_snapshot",
)
FAILURE_RECEIPT_HINT_TOKENS = (
    "统一失败契约",
    "失败契约",
    "failure contract",
    "failure_contract",
    "failure receipt",
    "failure_receipt",
    "adapter failure receipt",
    "adapter_failure",
    "ui_adapter_failure",
    "watchdog_failure_receipt_contract",
    "suggested_restart_stage",
    "repairability",
    "blame_domain",
)
WATCHDOG_PIPELINE_REPAIR_RECEIPT_HINT_TOKENS = (
    "pipeline repair receipt",
    "pipeline_repair_receipt",
    "watchdog pipeline repair",
    "repair ledger",
    "next_eligible_contract",
    "watchdog 聚合账本",
)
REPROVE_STRUCTURED_POC_HANDOFF_HINT_TOKENS = (
    "reprove_structured_poc_handoff",
    "structured poc handoff",
    "结构化 poc 交接",
    "poc 输入与 reprove 结果",
    "parse_failure_reason_code",
    "valid_output_files",
    "reprove_stage_receipt_path",
    "reprove_shared_verdict_receipt_path",
)
CANCEL_RECEIPT_OPTIONAL_KEYS = (
    "schema_version",
    "receipt_kind",
    "snapshot_kind",
    "run_id",
    "repo",
    "trigger_source",
    "cancel_trigger_source",
    "cancelled_at",
    "previous_stage",
    "previous_status",
    "final_stage",
    "final_status",
    "cancel_conclusion",
    "canonical_conclusion_field",
    "reason_code",
    "artifact_name",
    "cancel_receipt_path",
        "cancel_terminal_snapshot_path",
        "cancel_terminal_snapshot",
        "terminal_snapshot_path",
        "final_run_snapshot_path",
        "source_path",
    "source_kind",
    "completion_token",
    "previous_completion_token",
    "completion_like_token",
    "pre_cancel_stage",
    "pre_cancel_status",
    "cancel_triggered_at",
    "terminal_stage",
    "terminal_status",
    "terminal_conclusion",
    "terminal_conclusion_field",
    "terminal_completion_token",
    "downstream_conclusion_field",
)
SELF_ITERATE_EXECUTE_NOOP_REASON_CODES = {
    "no_applicable_updates",
    "all_actions_deferred",
    "mapping_only_reconcile",
    "builtin_fallback_nochange",
    "all_actions_skipped",
}
DEPENDENCY_CAPACITY_REASON_CODE = "dependency_capacity_blocked"
DEPENDENCY_CAPACITY_FAILURE_CLASS = "dependency_capacity"
DEPENDENCY_CAPACITY_COVERAGE_KEY = "dependency_capacity_blocking_gate"
DEPENDENCY_CAPACITY_TEMPLATE_ID = f"fallback.{DEPENDENCY_CAPACITY_COVERAGE_KEY}"
DEPENDENCY_CAPACITY_FINGERPRINTS = ["29cd2c14679b2df5"]
DEFERRED_DECISION_REASON_CODES = {
    "waiting_window",
    "waiting_window_cached",
    "waiting_approval",
    "backoff",
    "blocked",
    DEPENDENCY_CAPACITY_REASON_CODE,
    "mixed_blockers",
}
SKIPPED_DECISION_REASON_CODES = {"already_handled", "before_effective_window", "active_run_exists"}
SELF_ITERATE_EXECUTE_DECISION_BASIS_KEYS = (
    "apply_now_count",
    "deferred_count",
    "mark_covered_action_count",
    "code_action_count",
    "code_action_applied_count",
    "code_action_skipped_count",
    "applied_updates",
    "reconciled_updates",
    "code_change_count",
)
SELF_ITERATE_EXECUTE_NEXT_TRIGGER = "SELF_ITERATE_VERIFY"
SELF_ITERATE_EXECUTE_DECISION_CONTRACT_OPTIONAL_KEYS = (
    "contract_version",
    "decision",
    "outcome",
    "decision_reason",
    "reason_code",
    "noop_reason_code",
    "trigger_source",
    "handoff_token",
    "resume_token",
    "source_cursor",
    "handled_cursor",
    "next_poll_hint",
    "blocking_key",
    "next_expected_trigger",
)
SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES = ("self_iterate_start_lineage_bridge",)
SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES = ("fallback.self_iterate_start_lineage_bridge",)
SELF_ITERATE_REPORT_DECISION_CONTRACT_OPTIONAL_KEYS = (
    "contract_version",
    "decision",
    "outcome",
    "decision_reason",
    "reason_code",
    "short_circuit_path",
    "summary_headline",
    "used_fallback_summary",
    "trigger_source",
    "handoff_token",
    "resume_token",
    "source_cursor",
    "handled_cursor",
    "next_poll_hint",
    "blocking_key",
    "next_expected_trigger",
    "wake_source",
    "recommended_sleep_ms",
    "next_expected_event_ts",
    "terminal_stage",
)
SELF_ITERATE_REPORT_DECISION_BASIS_KEYS = (
    "decision",
    "outcome",
    "reason_code",
    "decision_reason",
    "short_circuit_path",
    "summary_headline",
    "used_fallback_summary",
    "next_expected_trigger",
    "wake_source",
    "recommended_sleep_ms",
    "terminal_stage",
    "board_direction",
)
SELF_ITERATE_EXECUTE_DECISION_BASIS_OPTIONAL_KEYS = (
    "decision",
    "outcome",
    "reason_code",
    "decision_reason",
    "noop_reason_code",
) + SELF_ITERATE_EXECUTE_DECISION_BASIS_KEYS + (
    "skipped_reason_counts",
    "skipped_action_titles",
    "reconciled_fingerprints",
)
STAGE_RUNTIME_DIAGNOSTIC_LEGACY_COVERAGE_ALIASES = ("stage_runtime_contract",)
STAGE_RUNTIME_DIAGNOSTIC_LEGACY_TEMPLATE_ALIASES = ("fallback.stage_runtime_contract",)
SELF_ITERATE_START_CONTRACT_HINT_TOKENS = (
    "启动契约",
    "startup contract",
    "self_iterate_start_created",
    "created_run_id",
    "self_iterate_start_contract_path",
    "startup_contract_path",
    "source_repo",
    "start_stage",
    "entrypoint_mode",
    "expected_next_stage",
    "trigger_reason",
    "decision",
    "handoff",
    "reason_code",
    "trigger_source",
    "handoff_token",
    "resume_token",
    "compatibility_mode",
    "bridge_kind",
    "canonical_coverage_key",
    "canonical_template_id",
    "parent_run_id",
    "lineage_parent_run_id",
    "blocking_key",
    "lineage",
    "lineage_bridge",
    "bridge",
    "self_iterate_start_lineage_bridge",
    "lineage_bridge_coverage_families",
    "lineage_bridge_template_families",
    "lineage_bridge_resolution_coverage_aliases",
    "lineage_bridge_resolution_template_aliases",
    "resolution_coverage_keys",
    "resolution_template_ids",
    "lineage_bridge_resolution_coverage_keys",
    "lineage_bridge_resolution_template_ids",
    "bridge_resolution_coverage_keys",
    "bridge_resolution_template_ids",
)
TICK_RUN_ADVANCED_HINT_TOKENS = (
    "推进摘要",
    "推进回执",
    "成功推进摘要",
    "结构化推进摘要",
    "结构化推进回执",
    "transition receipt",
    "advance receipt",
    "selected_run_id",
    "from_stage",
    "to_stage",
    "selection_reason",
    "queue_snapshot",
    "remaining_ready_count",
    "remaining_runnable_count",
    "state_before",
    "state_after",
)
SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_HINT_TOKENS = (
    "collect_summary",
    "summary_kind",
    "summary_version",
    "generated_at",
    "board_path",
    "payload_path",
    "board_generated_at",
    "board_snapshot_source",
    "review_input_source",
    "watermark_source",
    "board_watermark",
    "input_watermark",
    "previous_generated_at",
    "previous_board_generated_at",
    "previous_payload_path",
    "previous_board_path",
    "previous_input_watermark",
    "previous_board_watermark",
    "previous_summary",
    "previous_collect_summary",
    "board_stats",
    "open_group_count",
    "covered_group_count",
    "actionable_group_count",
    "low_signal_group_count",
    "统一增量摘要",
    "输入水位",
    "incremental summary",
)
SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_HINT_TOKENS = (
    "统一阶段产物契约",
    "保持主流程，统一阶段产物契约",
    "阶段产物契约并集中解析",
    "artifact resolver",
    "artifact contract",
    "artifact、判因结果和下一步指令",
    "artifact、判定结果和下一步指令",
    "canonical key",
    "别名兼容",
    "缺失分类",
    "结构化输出",
    "来源标注",
    "回执 lineage",
    "lineage 交接",
    "lineage handoff",
    "artifact_resolvers",
    "canonical_artifact_resolvers",
    "artifact_sources",
    "canonical_artifact_sources",
)
RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_HINT_TOKENS = (
    "receipt-driven single-flight handoff",
    "single-flight handoff",
    "single-flight",
    "单票据单飞行交接",
    "单票据单飞",
    "单飞行交接",
    "dependency_ticket",
    "receipt_id",
    "权威交接票据",
)
STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_HINT_TOKENS = (
    "把结构化回执变成默认交接事实源",
    "把结构化回执升级为阶段交接默认事实源",
    "structured receipt as default fact source",
    "structured receipt",
    "default fact source",
    "默认事实源",
    "baseline receipt reuse",
    "baseline receipt",
    "baseline_receipt_id",
    "baseline_receipt_path",
    "baseline_reuse_strategy",
    "evidence_hash",
    "watermark",
    "同-attempt",
    "差量校验",
    "增量校验",
)
LEGACY_SUGGESTION_RESOLUTION_ALIASES = {
    "ab31ed9dd1a111de": {
        "coverage_key": "self_iterate_review_evidence_bundle",
        "template_id": "fallback.self_iterate_review_evidence_bundle",
    },
    **{
        fingerprint: {
            "coverage_key": CANCEL_RECEIPT_COVERAGE_FAMILIES[0],
            "template_id": CANCEL_RECEIPT_TEMPLATE_FAMILIES[0],
            "coverage_families": list(CANCEL_RECEIPT_COVERAGE_FAMILIES),
            "template_families": list(CANCEL_RECEIPT_TEMPLATE_FAMILIES),
            "legacy_coverage_aliases": list(CANCEL_RECEIPT_COVERAGE_FAMILIES[1:]),
            "legacy_template_aliases": list(CANCEL_RECEIPT_TEMPLATE_FAMILIES[1:]),
            "resolution_coverage_aliases": list(CANCEL_RECEIPT_COVERAGE_FAMILIES),
            "resolution_template_aliases": list(CANCEL_RECEIPT_TEMPLATE_FAMILIES),
        }
        for fingerprint in CANCEL_RECEIPT_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": "tick_run_advanced_receipt",
            "template_id": "fallback.tick_run_advanced_receipt",
            "coverage_families": list(TICK_RUN_ADVANCED_RECEIPT_COVERAGE_FAMILIES),
            "template_families": list(TICK_RUN_ADVANCED_RECEIPT_TEMPLATE_FAMILIES),
            "legacy_coverage_aliases": list(TICK_RUN_ADVANCED_RECEIPT_LEGACY_COVERAGE_ALIASES),
            "legacy_template_aliases": list(TICK_RUN_ADVANCED_RECEIPT_LEGACY_TEMPLATE_ALIASES),
            "capability_coverage_aliases": list(TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_ALIASES),
            "capability_template_aliases": list(TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_TEMPLATE_ALIASES),
            "resolution_coverage_aliases": list(TICK_RUN_ADVANCED_RECEIPT_RESOLUTION_COVERAGE_ALIASES),
            "resolution_template_aliases": list(TICK_RUN_ADVANCED_RECEIPT_RESOLUTION_TEMPLATE_ALIASES),
        }
        for fingerprint in TICK_RUN_ADVANCED_RECEIPT_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": STAGE_RECEIPT_COVERAGE_FAMILIES[0],
            "template_id": STAGE_RECEIPT_TEMPLATE_FAMILIES[0],
            "coverage_families": list(STAGE_RECEIPT_COVERAGE_FAMILIES),
            "template_families": list(STAGE_RECEIPT_TEMPLATE_FAMILIES),
            "resolution_coverage_aliases": list(STAGE_RECEIPT_COVERAGE_FAMILIES),
            "resolution_template_aliases": list(STAGE_RECEIPT_TEMPLATE_FAMILIES),
        }
        for fingerprint in STAGE_RECEIPT_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": FAILURE_RECEIPT_COVERAGE_FAMILIES[0],
            "template_id": FAILURE_RECEIPT_TEMPLATE_FAMILIES[0],
            "coverage_families": list(FAILURE_RECEIPT_COVERAGE_FAMILIES),
            "template_families": list(FAILURE_RECEIPT_TEMPLATE_FAMILIES),
            "legacy_coverage_aliases": list(FAILURE_RECEIPT_LEGACY_COVERAGE_ALIASES),
            "legacy_template_aliases": list(FAILURE_RECEIPT_LEGACY_TEMPLATE_ALIASES),
            "resolution_coverage_aliases": list(FAILURE_RECEIPT_RESOLUTION_COVERAGE_ALIASES),
            "resolution_template_aliases": list(FAILURE_RECEIPT_RESOLUTION_TEMPLATE_ALIASES),
        }
        for fingerprint in FAILURE_RECEIPT_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": "compare_context_contract",
            "template_id": "fallback.compare_context_contract",
        }
        for fingerprint in TARGET_COLLECTION_NO_CHANGE_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": "structured_decision_receipt",
            "template_id": "fallback.structured_decision_receipt",
        }
        for fingerprint in (
            *SELF_ITERATE_REPORT_DECISION_CONTRACT_BRIDGE_FINGERPRINTS,
            *SELF_ITERATE_EXECUTE_NOOP_BRIDGE_FINGERPRINTS,
        )
    },
    **{
        fingerprint: {
            "coverage_key": SELF_ITERATE_COLLECT_SUMMARY_KIND,
            "template_id": f"fallback.{SELF_ITERATE_COLLECT_SUMMARY_KIND}",
            "coverage_families": list(SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_COVERAGE_FAMILIES),
            "template_families": list(SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_TEMPLATE_FAMILIES),
            "resolution_coverage_aliases": list(SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_COVERAGE_FAMILIES),
            "resolution_template_aliases": list(SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_TEMPLATE_FAMILIES),
        }
        for fingerprint in SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[0],
            "template_id": SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES[0],
            "coverage_families": list(SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES),
            "template_families": list(SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES),
            "resolution_coverage_aliases": list(SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES),
            "resolution_template_aliases": list(SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES),
        }
        for fingerprint in SHARED_VERDICT_RECEIPT_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_COVERAGE_KEY,
            "template_id": RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_TEMPLATE_ID,
            "coverage_families": [RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_COVERAGE_KEY],
            "template_families": [RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_TEMPLATE_ID],
            "capability_coverage_aliases": list(RECEIPT_PRIMARY_BINDING_CAPABILITY_COVERAGE_ALIASES),
            "capability_template_aliases": list(RECEIPT_PRIMARY_BINDING_CAPABILITY_TEMPLATE_ALIASES),
            "resolution_coverage_aliases": list(RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_RESOLUTION_COVERAGE_ALIASES),
            "resolution_template_aliases": list(RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_RESOLUTION_TEMPLATE_ALIASES),
        }
        for fingerprint in RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_COVERAGE_KEY,
            "template_id": STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_TEMPLATE_ID,
            "coverage_families": [STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_COVERAGE_KEY],
            "template_families": [STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_TEMPLATE_ID],
            "capability_coverage_aliases": list(RECEIPT_PRIMARY_BINDING_CAPABILITY_COVERAGE_ALIASES),
            "capability_template_aliases": list(RECEIPT_PRIMARY_BINDING_CAPABILITY_TEMPLATE_ALIASES),
            "resolution_coverage_aliases": list(
                STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_RESOLUTION_COVERAGE_ALIASES
            ),
            "resolution_template_aliases": list(
                STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_RESOLUTION_TEMPLATE_ALIASES
            ),
        }
        for fingerprint in STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES[0],
            "template_id": REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES[0],
            "coverage_families": list(REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES),
            "template_families": list(REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES),
            "resolution_coverage_aliases": list(REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES),
            "resolution_template_aliases": list(REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES),
        }
        for fingerprint in REPROVE_STRUCTURED_POC_HANDOFF_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": "tick_wake_contract",
            "template_id": "fallback.tick_wake_contract",
            "coverage_families": ["tick_wake_contract"],
            "template_families": ["fallback.tick_wake_contract"],
            "resolution_coverage_aliases": ["tick_wake_contract"],
            "resolution_template_aliases": ["fallback.tick_wake_contract"],
        }
        for fingerprint in TICK_WAKE_CONTRACT_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES[0],
            "template_id": SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_TEMPLATE_FAMILIES[0],
            "coverage_families": list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES),
            "template_families": list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_TEMPLATE_FAMILIES),
            "legacy_coverage_aliases": list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_BRIDGE_COVERAGE_ALIASES),
            "legacy_template_aliases": list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_BRIDGE_TEMPLATE_ALIASES),
            "resolution_coverage_aliases": list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES),
            "resolution_template_aliases": list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_TEMPLATE_FAMILIES),
        }
        for fingerprint in SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": "stage_runtime_diagnostic_contract",
            "template_id": "fallback.stage_runtime_diagnostic_contract",
        }
        for fingerprint in STAGE_RUNTIME_DIAGNOSTIC_BRIDGE_FINGERPRINTS
    },
    **{
        fingerprint: {
            "coverage_key": "self_iterate_start_contract",
            "template_id": "fallback.self_iterate_start_contract",
            "coverage_families": [
                "self_iterate_start_contract",
                *SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES,
            ],
            "template_families": [
                "fallback.self_iterate_start_contract",
                *SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES,
            ],
            "resolution_coverage_aliases": [
                "self_iterate_start_contract",
                *SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES,
            ],
            "resolution_template_aliases": [
                "fallback.self_iterate_start_contract",
                *SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES,
            ],
        }
        for fingerprint in SELF_ITERATE_START_CONTRACT_BRIDGE_FINGERPRINTS
    },
}
TARGET_COLLECTION_NO_CHANGE_HINT_TOKENS = (
    "目标收集结果已处理过",
    "已处理过",
    "无增量",
    "无新增",
    "空转",
    "幂等",
    "no_change",
    "no-change",
    "no change",
    "no_new_delta",
    "already handled",
    "already processed",
    "already_processed",
    "noop",
    "no-op",
    "skip_reason=no_new_delta",
    "recommended_next_action=noop",
    "一等 noop",
    "统一幂等跳过语义",
    "统一空转跳过语义",
    "标准化空转交接",
)
STAGE_RECEIPT_HINT_TOKENS = (
    "结构化阶段回执",
    "统一阶段回执",
    "阶段回执",
    "统一阶段交接回执",
    "阶段交接回执",
    "交接回执",
    "stage receipt",
    "stage_receipt",
    "stage_receipt_path",
    "handoff receipt",
    "transition receipt",
    "lineage_parent_receipt_path",
    "source_kind=stage_receipt",
)
STAGE_RUNTIME_COVERAGE_HINT_TOKENS = (
    "stage_runtime_contract",
    "stage runtime",
    "stage-runtime",
    "stage runtime diagnostic contract",
    "阶段入口预检",
    "入口预检",
    "阶段入口 preflight",
    "统一阶段入口 preflight",
    "preflight receipt",
    "adapter preflight",
    "adapter preflight snapshot",
    "execution package",
    "预检快照",
    "适配器预检",
    "compose readiness",
    "关键控件探测",
    "阶段运行时",
    "阶段租约",
    "租约",
    "lease_status",
    "lease status",
    "lease_id",
    "heartbeat_at",
    "progress_seq",
    "completion_token",
    "completion token",
    "previous_completion_token",
    "previous completion token",
    "完成令牌",
    "上一完成令牌",
    "上一阶段完成令牌",
)
TICK_WAKE_CONTRACT_HINT_TOKENS = (
    "tick_wake_contract",
    "wake_contract",
    "next_eligible_contract.wake_contract",
    "recommended_sleep_ms",
    "next_expected_event_ts",
    "resume_token",
    "结构化等待态",
    "固定间隔巡检",
    "固定节拍盲扫",
    "驱动全局调度",
)


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def now_iso() -> str:
    return now_utc().isoformat()


def isoformat_utc_from_path_mtime(path: Any) -> str:
    text = str(path or "").strip()
    if not text:
        return ""
    try:
        candidate = Path(text).expanduser()
        if not candidate.exists():
            return ""
        return dt.datetime.fromtimestamp(candidate.stat().st_mtime, tz=dt.timezone.utc).isoformat()
    except OSError:
        return ""


def workspace_root() -> Path:
    value = os.environ.get("OPENCLAW_WORKSPACE", "").strip()
    return Path(value).expanduser() if value else DEFAULT_WORKSPACE


def log_root() -> Path:
    value = os.environ.get("OPENCLAW_RUNTIME_LOG_ROOT", "").strip()
    if value:
        return Path(value).expanduser()
    return workspace_root() / "state" / "runtime_logs"


def suggestion_feed_dir(moment: Optional[dt.datetime] = None) -> Path:
    active = moment or now_utc()
    return log_root() / "_suggestions" / active.strftime("%Y") / active.strftime("%m")


def suggestion_feed_path(moment: Optional[dt.datetime] = None) -> Path:
    active = moment or now_utc()
    return suggestion_feed_dir(active) / f"suggestions-{active.strftime('%Y%m')}.jsonl"


def suggestion_board_dir(moment: Optional[dt.datetime] = None) -> Path:
    active = moment or now_utc()
    return log_root() / "_boards" / active.strftime("%Y") / active.strftime("%m")


def suggestion_brief_dir(moment: Optional[dt.datetime] = None) -> Path:
    active = moment or now_utc()
    return log_root() / "_briefs" / active.strftime("%Y") / active.strftime("%m")


def suggestion_resolution_dir() -> Path:
    return log_root() / "_suggestions"


def suggestion_resolution_path() -> Path:
    return suggestion_resolution_dir() / "resolutions.json"


def slugify(value: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in str(value or "").strip().lower())
    cleaned = "-".join(part for part in cleaned.split("-") if part)
    return cleaned or "task"


def parse_json_text(value: str, fallback: Any) -> Any:
    text = str(value or "").strip()
    if not text:
        return fallback
    try:
        return json.loads(text)
    except Exception:
        return fallback


def squish_text(value: Any, limit: int = 240) -> str:
    text = " ".join(str("" if value is None else value).split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)].rstrip() + "..."


def has_summary_value(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return True


def normalize_finish_idle_sample_list(value: Any, *, limit: int = 3) -> List[Dict[str, Any]]:
    if not isinstance(value, list):
        return []
    normalized: List[Dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        sample: Dict[str, Any] = {}
        for key in (
            "run_id",
            "repo",
            "stage",
            "status",
            "reason_code",
            "actionable_state",
            "blocking_key",
            "summary",
            "next_retry_at",
            "owner_heartbeat_age_ms",
            "count",
        ):
            if key not in item:
                continue
            raw = item.get(key)
            if raw is None:
                sample[key] = ""
            elif isinstance(raw, str):
                sample[key] = raw.strip()
            else:
                sample[key] = raw
        if sample:
            normalized.append(sample)
        if len(normalized) >= max(int(limit or 0), 0):
            break
    return normalized


def extract_finish_idle_sample_list(extra_meta: Optional[Dict[str, Any]], key: str, *, limit: int = 3) -> List[Dict[str, Any]]:
    if not isinstance(extra_meta, dict) or not key:
        return []
    sources: List[Any] = [extra_meta]
    for nested_key in ("decision_basis", "next_eligible_contract", "wake_contract"):
        nested = extra_meta.get(nested_key)
        if isinstance(nested, dict):
            sources.append(nested)
    for source in sources:
        value = source.get(key) if isinstance(source, dict) else None
        normalized = normalize_finish_idle_sample_list(value, limit=limit)
        if normalized:
            return normalized
    return []


def expand_finish_idle_sample_context(context: Dict[str, Any]) -> Dict[str, Any]:
    expanded = dict(context or {})
    representative_runs = extract_finish_idle_sample_list(expanded, "representative_runs")
    if representative_runs:
        expanded["representative_runs"] = representative_runs
    blocking_samples = extract_finish_idle_sample_list(expanded, "blocking_samples")
    if blocking_samples:
        expanded["blocking_samples"] = blocking_samples
    return expanded


def normalize_choice(value: Any, allowed: set[str], default: str) -> str:
    text = str(value or "").strip().lower()
    return text if text in allowed else default


def normalize_template_key(value: Any, limit: int = 160) -> str:
    return squish_text(value, limit).strip()


def normalize_template_keys(
    coverage_key: Any,
    template_id: Any,
    *,
    mirror: bool = False,
) -> tuple[str, str]:
    normalized_coverage_key = normalize_template_key(coverage_key)
    normalized_template_id = normalize_template_key(template_id)
    if mirror:
        if not normalized_coverage_key and normalized_template_id:
            normalized_coverage_key = normalized_template_id
        if not normalized_template_id and normalized_coverage_key:
            normalized_template_id = normalized_coverage_key
    return normalized_coverage_key, normalized_template_id


def fallback_template_id(coverage_key: str) -> str:
    normalized = normalize_template_key(coverage_key)
    return f"fallback.{normalized}" if normalized else ""


def extract_self_iterate_start_bridge_alias(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    direct = value.get("self_iterate_start_lineage_bridge")
    if isinstance(direct, dict) and direct:
        return dict(direct)
    direct = value.get("lineage_bridge")
    if isinstance(direct, dict) and direct:
        return dict(direct)
    direct = value.get("bridge")
    if isinstance(direct, dict) and direct:
        return dict(direct)
    lineage = value.get("lineage")
    if isinstance(lineage, dict):
        nested_lineage_bridge = lineage.get("lineage_bridge")
        if isinstance(nested_lineage_bridge, dict) and nested_lineage_bridge:
            return dict(nested_lineage_bridge)
        nested_bridge = lineage.get("bridge")
        if isinstance(nested_bridge, dict) and nested_bridge:
            return dict(nested_bridge)
        if any(
            has_summary_value(lineage.get(key))
            for key in (
                "coverage_key",
                "template_id",
                "bridge_kind",
                "canonical_coverage_key",
                "canonical_template_id",
                "created_run_id",
                "source_repo",
                "start_stage",
                "entrypoint_mode",
                "trigger_reason",
                "expected_next_stage",
                "decision",
                "reason_code",
                "trigger_source",
                "handoff_token",
                "resume_token",
                "idempotency_key",
                "compatibility_mode",
                "source_cursor",
                "handled_cursor",
                "next_poll_hint",
                "blocking_key",
            )
        ):
            return dict(lineage)
    return {}


def normalize_self_iterate_start_contract(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    lineage_bridge_source = extract_self_iterate_start_bridge_alias(value)
    bridge_seed = bool(lineage_bridge_source)
    contract = {
        "contract_version": normalize_finish_nonnegative_int(first_nonempty_text(value.get("contract_version"), "1")),
        "created_run_id": first_nonempty_text(
            value.get("created_run_id"),
            lineage_bridge_source.get("created_run_id"),
            value.get("run_id"),
            lineage_bridge_source.get("run_id"),
        ),
        "source_repo": first_nonempty_text(
            value.get("source_repo"),
            lineage_bridge_source.get("source_repo"),
            value.get("repo"),
            lineage_bridge_source.get("repo"),
        ),
        "start_stage": first_nonempty_text(
            value.get("start_stage"),
            lineage_bridge_source.get("start_stage"),
            value.get("initial_stage"),
            lineage_bridge_source.get("initial_stage"),
            value.get("next_stage_hint"),
            lineage_bridge_source.get("next_stage_hint"),
            value.get("expected_next_stage"),
            lineage_bridge_source.get("expected_next_stage"),
        ),
        "entrypoint_mode": first_nonempty_text(value.get("entrypoint_mode"), lineage_bridge_source.get("entrypoint_mode")),
        "trigger_reason": first_nonempty_text(value.get("trigger_reason"), lineage_bridge_source.get("trigger_reason")),
        "expected_next_stage": first_nonempty_text(
            value.get("expected_next_stage"),
            lineage_bridge_source.get("expected_next_stage"),
            value.get("next_stage_hint"),
            lineage_bridge_source.get("next_stage_hint"),
            value.get("start_stage"),
            lineage_bridge_source.get("start_stage"),
            value.get("initial_stage"),
            lineage_bridge_source.get("initial_stage"),
        ),
        "resume_token": first_nonempty_text(
            value.get("resume_token"),
            lineage_bridge_source.get("resume_token"),
            value.get("handoff_token"),
            lineage_bridge_source.get("handoff_token"),
        ),
        "idempotency_key": first_nonempty_text(
            value.get("idempotency_key"),
            lineage_bridge_source.get("idempotency_key"),
            value.get("blocking_key"),
            lineage_bridge_source.get("blocking_key"),
        ),
        "compatibility_mode": first_nonempty_text(
            value.get("compatibility_mode"),
            lineage_bridge_source.get("compatibility_mode"),
        ),
        "self_iterate_start_contract_path": first_nonempty_text(
            value.get("self_iterate_start_contract_path"),
            value.get("startup_contract_path"),
            lineage_bridge_source.get("self_iterate_start_contract_path"),
            lineage_bridge_source.get("startup_contract_path"),
        ),
        "startup_contract_path": first_nonempty_text(
            value.get("startup_contract_path"),
            value.get("self_iterate_start_contract_path"),
            lineage_bridge_source.get("startup_contract_path"),
            lineage_bridge_source.get("self_iterate_start_contract_path"),
        ),
        "coverage_key": first_nonempty_text(value.get("coverage_key"), "self_iterate_start_contract"),
        "template_id": first_nonempty_text(
            value.get("template_id"),
            fallback_template_id(first_nonempty_text(value.get("coverage_key"), "self_iterate_start_contract")),
            "fallback.self_iterate_start_contract",
        ),
        "bridge_kind": first_nonempty_text(
            value.get("bridge_kind"),
            lineage_bridge_source.get("bridge_kind"),
            "deterministic_reconcile_lineage_bridge",
        ),
        "canonical_coverage_key": first_nonempty_text(
            value.get("canonical_coverage_key"),
            lineage_bridge_source.get("canonical_coverage_key"),
            "self_iterate_start_contract",
        ),
        "canonical_template_id": first_nonempty_text(
            value.get("canonical_template_id"),
            lineage_bridge_source.get("canonical_template_id"),
            "fallback.self_iterate_start_contract",
        ),
        "decision": first_nonempty_text(value.get("decision"), "handoff").lower(),
        "reason_code": first_nonempty_text(value.get("reason_code"), "self_iterate_start_created"),
        "trigger_source": first_nonempty_text(value.get("trigger_source"), "self_iterate_start"),
        "handoff_token": first_nonempty_text(
            value.get("handoff_token"),
            lineage_bridge_source.get("handoff_token"),
            value.get("resume_token"),
            lineage_bridge_source.get("resume_token"),
            value.get("created_run_id"),
            lineage_bridge_source.get("created_run_id"),
            value.get("run_id"),
            lineage_bridge_source.get("run_id"),
        ),
        "source_cursor": first_nonempty_text(
            value.get("source_cursor"),
            lineage_bridge_source.get("source_cursor"),
            value.get("source_repo"),
            lineage_bridge_source.get("source_repo"),
            value.get("repo"),
            lineage_bridge_source.get("repo"),
        ),
        "handled_cursor": first_nonempty_text(
            value.get("handled_cursor"),
            lineage_bridge_source.get("handled_cursor"),
            value.get("created_run_id"),
            lineage_bridge_source.get("created_run_id"),
            value.get("handoff_token"),
            lineage_bridge_source.get("handoff_token"),
            value.get("resume_token"),
            lineage_bridge_source.get("resume_token"),
            value.get("run_id"),
            lineage_bridge_source.get("run_id"),
        ),
        "next_poll_hint": first_nonempty_text(
            value.get("next_poll_hint"),
            lineage_bridge_source.get("next_poll_hint"),
            value.get("expected_next_stage"),
            lineage_bridge_source.get("expected_next_stage"),
            value.get("next_stage_hint"),
            lineage_bridge_source.get("next_stage_hint"),
            value.get("start_stage"),
            lineage_bridge_source.get("start_stage"),
            value.get("initial_stage"),
            lineage_bridge_source.get("initial_stage"),
        ),
        "blocking_key": first_nonempty_text(
            value.get("blocking_key"),
            lineage_bridge_source.get("blocking_key"),
            value.get("source_repo"),
            lineage_bridge_source.get("source_repo"),
            value.get("repo"),
            lineage_bridge_source.get("repo"),
            value.get("idempotency_key"),
            lineage_bridge_source.get("idempotency_key"),
        ),
        "parent_run_id": first_nonempty_text(
            value.get("parent_run_id"),
            lineage_bridge_source.get("parent_run_id"),
            value.get("lineage_parent_run_id"),
            lineage_bridge_source.get("lineage_parent_run_id"),
        ),
        "lineage_parent_run_id": first_nonempty_text(
            value.get("lineage_parent_run_id"),
            lineage_bridge_source.get("lineage_parent_run_id"),
            value.get("parent_run_id"),
            lineage_bridge_source.get("parent_run_id"),
        ),
        "lineage_mode": first_nonempty_text(value.get("lineage_mode"), lineage_bridge_source.get("lineage_mode"), "bridge"),
        "lineage_bridge_coverage_key": first_nonempty_text(
            value.get("lineage_bridge_coverage_key"),
            value.get("source_lineage_bridge_coverage_key"),
            lineage_bridge_source.get("lineage_bridge_coverage_key"),
            lineage_bridge_source.get("source_lineage_bridge_coverage_key"),
            SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES[0],
        ),
        "lineage_bridge_template_id": first_nonempty_text(
            value.get("lineage_bridge_template_id"),
            value.get("source_lineage_bridge_template_id"),
            lineage_bridge_source.get("lineage_bridge_template_id"),
            lineage_bridge_source.get("source_lineage_bridge_template_id"),
            SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES[0],
        ),
        "source_lineage_bridge_coverage_key": first_nonempty_text(
            value.get("source_lineage_bridge_coverage_key"),
            value.get("lineage_bridge_coverage_key"),
            lineage_bridge_source.get("source_lineage_bridge_coverage_key"),
            lineage_bridge_source.get("lineage_bridge_coverage_key"),
            SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES[0],
        ),
        "source_lineage_bridge_template_id": first_nonempty_text(
            value.get("source_lineage_bridge_template_id"),
            value.get("lineage_bridge_template_id"),
            lineage_bridge_source.get("source_lineage_bridge_template_id"),
            lineage_bridge_source.get("lineage_bridge_template_id"),
            SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES[0],
        ),
    }
    if bridge_seed:
        if not has_summary_value(contract.get("entrypoint_mode")):
            contract["entrypoint_mode"] = "standalone"
        if not has_summary_value(contract.get("trigger_reason")):
            contract["trigger_reason"] = "self_iterate_start"
        if not has_summary_value(contract.get("expected_next_stage")):
            contract["expected_next_stage"] = first_nonempty_text(
                contract.get("start_stage"),
                "SELF_ITERATE_COLLECT",
            )
        if not has_summary_value(contract.get("resume_token")):
            contract["resume_token"] = first_nonempty_text(
                contract.get("handoff_token"),
                contract.get("created_run_id"),
            )
        if not has_summary_value(contract.get("idempotency_key")):
            contract["idempotency_key"] = first_nonempty_text(
                contract.get("source_repo"),
                contract.get("blocking_key"),
            )
        if not has_summary_value(contract.get("compatibility_mode")):
            contract["compatibility_mode"] = "additive_backward_compatible"
        if not has_summary_value(contract.get("startup_contract_path")) and has_summary_value(
            contract.get("self_iterate_start_contract_path")
        ):
            contract["startup_contract_path"] = first_nonempty_text(contract.get("self_iterate_start_contract_path"))
        if not has_summary_value(contract.get("self_iterate_start_contract_path")) and has_summary_value(
            contract.get("startup_contract_path")
        ):
            contract["self_iterate_start_contract_path"] = first_nonempty_text(contract.get("startup_contract_path"))
    required = (
        "created_run_id",
        "source_repo",
        "start_stage",
        "entrypoint_mode",
        "trigger_reason",
        "expected_next_stage",
        "resume_token",
        "idempotency_key",
    )
    if contract["decision"] and contract["decision"] != "handoff":
        return {}
    if not all(has_summary_value(contract.get(key)) for key in required):
        return {}
    contract["coverage_families"] = unique_text_list(
        normalize_resolution_alias_list(value.get("coverage_families", []), kind="coverage_key")
        + [contract["coverage_key"], contract["lineage_bridge_coverage_key"]]
    )
    contract["template_families"] = unique_text_list(
        normalize_resolution_alias_list(value.get("template_families", []), kind="template_id")
        + [contract["template_id"], contract["lineage_bridge_template_id"]]
    )
    contract["resolution_coverage_aliases"] = unique_text_list(
        normalize_resolution_alias_list(
            value.get("resolution_coverage_aliases", value.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + list(contract["coverage_families"])
    )
    contract["resolution_template_aliases"] = unique_text_list(
        normalize_resolution_alias_list(
            value.get("resolution_template_aliases", value.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + list(contract["template_families"])
    )
    contract["lineage_bridge_coverage_families"] = unique_text_list(
        normalize_resolution_alias_list(
            value.get(
                "lineage_bridge_coverage_families",
                value.get("bridge_coverage_families", lineage_bridge_source.get("coverage_families", [])),
            ),
            kind="coverage_key",
        )
        + list(contract["coverage_families"])
    )
    contract["lineage_bridge_template_families"] = unique_text_list(
        normalize_resolution_alias_list(
            value.get(
                "lineage_bridge_template_families",
                value.get("bridge_template_families", lineage_bridge_source.get("template_families", [])),
            ),
            kind="template_id",
        )
        + list(contract["template_families"])
    )
    contract["lineage_bridge_resolution_coverage_aliases"] = unique_text_list(
        normalize_resolution_alias_list(
            value.get(
                "lineage_bridge_resolution_coverage_aliases",
                value.get(
                    "bridge_resolution_coverage_aliases",
                    value.get(
                        "bridge_resolution_coverage_keys",
                        value.get(
                        "lineage_bridge_resolution_coverage_keys",
                            lineage_bridge_source.get("resolution_coverage_aliases", []),
                        ),
                    ),
                ),
            ),
            kind="coverage_key",
        )
        + list(contract["lineage_bridge_coverage_families"])
    )
    contract["lineage_bridge_resolution_template_aliases"] = unique_text_list(
        normalize_resolution_alias_list(
            value.get(
                "lineage_bridge_resolution_template_aliases",
                value.get(
                    "bridge_resolution_template_aliases",
                    value.get(
                        "bridge_resolution_template_ids",
                        value.get(
                        "lineage_bridge_resolution_template_ids",
                            lineage_bridge_source.get("resolution_template_aliases", []),
                        ),
                    ),
                ),
            ),
            kind="template_id",
        )
        + list(contract["lineage_bridge_template_families"])
    )
    contract["resolution_coverage_keys"] = list(contract["resolution_coverage_aliases"])
    contract["resolution_template_ids"] = list(contract["resolution_template_aliases"])
    contract["bridge_coverage_families"] = list(contract["lineage_bridge_coverage_families"])
    contract["bridge_template_families"] = list(contract["lineage_bridge_template_families"])
    contract["lineage_bridge_resolution_coverage_keys"] = list(contract["lineage_bridge_resolution_coverage_aliases"])
    contract["lineage_bridge_resolution_template_ids"] = list(contract["lineage_bridge_resolution_template_aliases"])
    contract["bridge_resolution_coverage_aliases"] = list(contract["lineage_bridge_resolution_coverage_aliases"])
    contract["bridge_resolution_coverage_keys"] = list(contract["lineage_bridge_resolution_coverage_aliases"])
    contract["bridge_resolution_template_aliases"] = list(contract["lineage_bridge_resolution_template_aliases"])
    contract["bridge_resolution_template_ids"] = list(contract["lineage_bridge_resolution_template_aliases"])
    return contract


def normalize_self_iterate_start_lineage_bridge(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    bridge_source = extract_self_iterate_start_bridge_alias(value)
    bridge_input = {**bridge_source, **value}
    contract_source = (
        bridge_input.get("self_iterate_start_contract")
        if isinstance(bridge_input.get("self_iterate_start_contract"), dict)
        else bridge_input
    )
    contract = normalize_self_iterate_start_contract(contract_source)
    if not contract and not any(
        has_summary_value(bridge_input.get(key))
        for key in (
            "created_run_id",
            "source_repo",
            "repo",
            "start_stage",
            "initial_stage",
            "expected_next_stage",
            "handoff_token",
            "resume_token",
            "lineage_bridge_coverage_key",
            "lineage_bridge_template_id",
        )
    ):
        return {}
    coverage_key = first_nonempty_text(
        bridge_input.get("coverage_key"),
        bridge_input.get("lineage_bridge_coverage_key"),
        contract.get("lineage_bridge_coverage_key"),
    ) or SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES[0]
    template_id = first_nonempty_text(
        bridge_input.get("template_id"),
        bridge_input.get("lineage_bridge_template_id"),
        contract.get("lineage_bridge_template_id"),
    ) or SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES[0]
    bridge = {
        "contract_version": normalize_finish_nonnegative_int(first_nonempty_text(bridge_input.get("contract_version"), "1")),
        "bridge_kind": first_nonempty_text(
            bridge_input.get("bridge_kind"),
            "deterministic_reconcile_lineage_bridge",
        ),
        "coverage_key": coverage_key,
        "template_id": template_id,
        "source_lineage_bridge_coverage_key": coverage_key,
        "source_lineage_bridge_template_id": template_id,
        "canonical_coverage_key": first_nonempty_text(
            bridge_input.get("canonical_coverage_key"),
            "self_iterate_start_contract",
        ),
        "canonical_template_id": first_nonempty_text(
            bridge_input.get("canonical_template_id"),
            "fallback.self_iterate_start_contract",
        ),
        "created_run_id": first_nonempty_text(
            bridge_input.get("created_run_id"),
            contract.get("created_run_id"),
            bridge_input.get("run_id"),
        ),
        "source_repo": first_nonempty_text(
            bridge_input.get("source_repo"),
            contract.get("source_repo"),
            bridge_input.get("repo"),
        ),
        "start_stage": first_nonempty_text(
            bridge_input.get("start_stage"),
            contract.get("start_stage"),
            bridge_input.get("initial_stage"),
            bridge_input.get("expected_next_stage"),
        ),
        "decision": first_nonempty_text(bridge_input.get("decision"), contract.get("decision"), "handoff").lower(),
        "reason_code": first_nonempty_text(
            bridge_input.get("reason_code"),
            contract.get("reason_code"),
            "self_iterate_start_created",
        ),
        "trigger_source": first_nonempty_text(
            bridge_input.get("trigger_source"),
            contract.get("trigger_source"),
            "self_iterate_start",
        ),
        "handoff_token": first_nonempty_text(
            bridge_input.get("handoff_token"),
            contract.get("handoff_token"),
            bridge_input.get("resume_token"),
        ),
        "resume_token": first_nonempty_text(
            bridge_input.get("resume_token"),
            contract.get("resume_token"),
            bridge_input.get("handoff_token"),
        ),
        "entrypoint_mode": first_nonempty_text(bridge_input.get("entrypoint_mode"), contract.get("entrypoint_mode")),
        "expected_next_stage": first_nonempty_text(
            bridge_input.get("expected_next_stage"),
            contract.get("expected_next_stage"),
            bridge_input.get("start_stage"),
        ),
        "trigger_reason": first_nonempty_text(bridge_input.get("trigger_reason"), contract.get("trigger_reason")),
        "compatibility_mode": first_nonempty_text(
            bridge_input.get("compatibility_mode"),
            contract.get("compatibility_mode"),
        ),
        "self_iterate_start_contract_path": first_nonempty_text(
            bridge_input.get("self_iterate_start_contract_path"),
            bridge_input.get("startup_contract_path"),
            contract.get("self_iterate_start_contract_path"),
            contract.get("startup_contract_path"),
        ),
        "startup_contract_path": first_nonempty_text(
            bridge_input.get("startup_contract_path"),
            bridge_input.get("self_iterate_start_contract_path"),
            contract.get("startup_contract_path"),
            contract.get("self_iterate_start_contract_path"),
        ),
        "idempotency_key": first_nonempty_text(bridge_input.get("idempotency_key"), contract.get("idempotency_key")),
        "source_cursor": first_nonempty_text(
            bridge_input.get("source_cursor"),
            contract.get("source_cursor"),
            bridge_input.get("source_repo"),
            bridge_input.get("repo"),
        ),
        "handled_cursor": first_nonempty_text(
            bridge_input.get("handled_cursor"),
            contract.get("handled_cursor"),
            bridge_input.get("created_run_id"),
            bridge_input.get("handoff_token"),
            bridge_input.get("resume_token"),
        ),
        "next_poll_hint": first_nonempty_text(
            bridge_input.get("next_poll_hint"),
            contract.get("next_poll_hint"),
            bridge_input.get("start_stage"),
            bridge_input.get("expected_next_stage"),
        ),
        "blocking_key": first_nonempty_text(
            bridge_input.get("blocking_key"),
            contract.get("blocking_key"),
            bridge_input.get("source_repo"),
            bridge_input.get("repo"),
            bridge_input.get("idempotency_key"),
        ),
        "parent_run_id": first_nonempty_text(
            bridge_input.get("parent_run_id"),
            contract.get("parent_run_id"),
            bridge_input.get("lineage_parent_run_id"),
        ),
        "lineage_parent_run_id": first_nonempty_text(
            bridge_input.get("lineage_parent_run_id"),
            contract.get("lineage_parent_run_id"),
            bridge_input.get("parent_run_id"),
        ),
        "lineage_mode": first_nonempty_text(bridge_input.get("lineage_mode"), contract.get("lineage_mode"), "bridge"),
    }
    bridge["coverage_families"] = unique_text_list(
        normalize_resolution_alias_list(bridge_input.get("coverage_families", []), kind="coverage_key")
        + [bridge["canonical_coverage_key"], bridge["coverage_key"]]
    )
    bridge["template_families"] = unique_text_list(
        normalize_resolution_alias_list(bridge_input.get("template_families", []), kind="template_id")
        + [bridge["canonical_template_id"], bridge["template_id"]]
    )
    bridge["resolution_coverage_aliases"] = unique_text_list(
        normalize_resolution_alias_list(
            bridge_input.get("resolution_coverage_aliases", bridge_input.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + list(bridge["coverage_families"])
    )
    bridge["resolution_template_aliases"] = unique_text_list(
        normalize_resolution_alias_list(
            bridge_input.get("resolution_template_aliases", bridge_input.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + list(bridge["template_families"])
    )
    bridge["lineage_bridge_coverage_families"] = unique_text_list(
        normalize_resolution_alias_list(
            bridge_input.get(
                "lineage_bridge_coverage_families",
                bridge_input.get("bridge_coverage_families", []),
            ),
            kind="coverage_key",
        )
        + list(bridge["coverage_families"])
    )
    bridge["lineage_bridge_template_families"] = unique_text_list(
        normalize_resolution_alias_list(
            bridge_input.get(
                "lineage_bridge_template_families",
                bridge_input.get("bridge_template_families", []),
            ),
            kind="template_id",
        )
        + list(bridge["template_families"])
    )
    bridge["lineage_bridge_resolution_coverage_aliases"] = unique_text_list(
        normalize_resolution_alias_list(
            bridge_input.get(
                "lineage_bridge_resolution_coverage_aliases",
                bridge_input.get(
                    "bridge_resolution_coverage_aliases",
                    bridge_input.get(
                        "bridge_resolution_coverage_keys",
                        bridge_input.get("lineage_bridge_resolution_coverage_keys", []),
                    ),
                ),
            ),
            kind="coverage_key",
        )
        + list(bridge["resolution_coverage_aliases"])
    )
    bridge["lineage_bridge_resolution_template_aliases"] = unique_text_list(
        normalize_resolution_alias_list(
            bridge_input.get(
                "lineage_bridge_resolution_template_aliases",
                bridge_input.get(
                    "bridge_resolution_template_aliases",
                    bridge_input.get(
                        "bridge_resolution_template_ids",
                        bridge_input.get("lineage_bridge_resolution_template_ids", []),
                    ),
                ),
            ),
            kind="template_id",
        )
        + list(bridge["resolution_template_aliases"])
    )
    bridge["resolution_coverage_keys"] = list(bridge["resolution_coverage_aliases"])
    bridge["resolution_template_ids"] = list(bridge["resolution_template_aliases"])
    bridge["bridge_coverage_families"] = list(bridge["lineage_bridge_coverage_families"])
    bridge["bridge_template_families"] = list(bridge["lineage_bridge_template_families"])
    bridge["lineage_bridge_resolution_coverage_keys"] = list(bridge["lineage_bridge_resolution_coverage_aliases"])
    bridge["lineage_bridge_resolution_template_ids"] = list(bridge["lineage_bridge_resolution_template_aliases"])
    bridge["bridge_resolution_coverage_aliases"] = list(bridge["lineage_bridge_resolution_coverage_aliases"])
    bridge["bridge_resolution_coverage_keys"] = list(bridge["lineage_bridge_resolution_coverage_aliases"])
    bridge["bridge_resolution_template_aliases"] = list(bridge["lineage_bridge_resolution_template_aliases"])
    bridge["bridge_resolution_template_ids"] = list(bridge["lineage_bridge_resolution_template_aliases"])
    required = (
        "coverage_key",
        "template_id",
        "created_run_id",
        "source_repo",
        "start_stage",
        "decision",
        "reason_code",
        "trigger_source",
        "handoff_token",
    )
    if not all(has_summary_value(bridge.get(key)) for key in required):
        return {}
    return bridge


def build_self_iterate_start_lineage_payload(
    value: Any,
    *,
    contract: Optional[Dict[str, Any]] = None,
    bridge: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    normalized_contract = normalize_self_iterate_start_contract(contract if isinstance(contract, dict) else value)
    normalized_bridge = dict(bridge) if isinstance(bridge, dict) and bridge else normalize_self_iterate_start_lineage_bridge(
        {**value, "self_iterate_start_contract": normalized_contract} if normalized_contract else value
    )
    if not normalized_bridge:
        return {}
    lineage_source = value.get("lineage") if isinstance(value.get("lineage"), dict) else {}
    resolution_coverage_aliases = (
        list(normalized_contract.get("resolution_coverage_aliases", []))
        if isinstance(normalized_contract.get("resolution_coverage_aliases"), list)
        else list(normalized_bridge.get("resolution_coverage_aliases", []))
    )
    resolution_template_aliases = (
        list(normalized_contract.get("resolution_template_aliases", []))
        if isinstance(normalized_contract.get("resolution_template_aliases"), list)
        else list(normalized_bridge.get("resolution_template_aliases", []))
    )
    lineage = {
        "mode": first_nonempty_text(
            lineage_source.get("mode"),
            lineage_source.get("lineage_mode"),
            normalized_contract.get("lineage_mode"),
            normalized_bridge.get("lineage_mode"),
            "bridge",
        ),
        "parent_run_id": first_nonempty_text(
            lineage_source.get("parent_run_id"),
            lineage_source.get("lineage_parent_run_id"),
            normalized_contract.get("parent_run_id"),
            normalized_bridge.get("parent_run_id"),
        ),
        "lineage_parent_run_id": first_nonempty_text(
            lineage_source.get("lineage_parent_run_id"),
            lineage_source.get("parent_run_id"),
            normalized_contract.get("lineage_parent_run_id"),
            normalized_bridge.get("lineage_parent_run_id"),
        ),
        "coverage_key": first_nonempty_text(
            normalized_contract.get("coverage_key"),
            normalized_bridge.get("canonical_coverage_key"),
        ),
        "template_id": first_nonempty_text(
            normalized_contract.get("template_id"),
            normalized_bridge.get("canonical_template_id"),
        ),
        "created_run_id": first_nonempty_text(
            normalized_bridge.get("created_run_id"),
            normalized_contract.get("created_run_id"),
        ),
        "source_repo": first_nonempty_text(
            normalized_bridge.get("source_repo"),
            normalized_contract.get("source_repo"),
        ),
        "start_stage": first_nonempty_text(
            normalized_bridge.get("start_stage"),
            normalized_contract.get("start_stage"),
        ),
        "entrypoint_mode": first_nonempty_text(
            normalized_bridge.get("entrypoint_mode"),
            normalized_contract.get("entrypoint_mode"),
        ),
        "trigger_reason": first_nonempty_text(
            normalized_bridge.get("trigger_reason"),
            normalized_contract.get("trigger_reason"),
        ),
        "expected_next_stage": first_nonempty_text(
            normalized_bridge.get("expected_next_stage"),
            normalized_contract.get("expected_next_stage"),
        ),
        "decision": first_nonempty_text(
            normalized_bridge.get("decision"),
            normalized_contract.get("decision"),
            "handoff",
        ).lower(),
        "reason_code": first_nonempty_text(
            normalized_bridge.get("reason_code"),
            normalized_contract.get("reason_code"),
            "self_iterate_start_created",
        ),
        "trigger_source": first_nonempty_text(
            normalized_bridge.get("trigger_source"),
            normalized_contract.get("trigger_source"),
            "self_iterate_start",
        ),
        "handoff_token": first_nonempty_text(
            normalized_bridge.get("handoff_token"),
            normalized_contract.get("handoff_token"),
            normalized_bridge.get("resume_token"),
            normalized_contract.get("resume_token"),
        ),
        "resume_token": first_nonempty_text(
            normalized_bridge.get("resume_token"),
            normalized_contract.get("resume_token"),
            normalized_bridge.get("handoff_token"),
            normalized_contract.get("handoff_token"),
        ),
        "idempotency_key": first_nonempty_text(
            normalized_bridge.get("idempotency_key"),
            normalized_contract.get("idempotency_key"),
        ),
        "compatibility_mode": first_nonempty_text(
            normalized_bridge.get("compatibility_mode"),
            normalized_contract.get("compatibility_mode"),
        ),
        "self_iterate_start_contract_path": first_nonempty_text(
            normalized_bridge.get("self_iterate_start_contract_path"),
            normalized_contract.get("self_iterate_start_contract_path"),
            normalized_bridge.get("startup_contract_path"),
            normalized_contract.get("startup_contract_path"),
        ),
        "startup_contract_path": first_nonempty_text(
            normalized_bridge.get("startup_contract_path"),
            normalized_contract.get("startup_contract_path"),
            normalized_bridge.get("self_iterate_start_contract_path"),
            normalized_contract.get("self_iterate_start_contract_path"),
        ),
        "source_cursor": first_nonempty_text(
            normalized_bridge.get("source_cursor"),
            normalized_contract.get("source_cursor"),
        ),
        "handled_cursor": first_nonempty_text(
            normalized_bridge.get("handled_cursor"),
            normalized_contract.get("handled_cursor"),
        ),
        "next_poll_hint": first_nonempty_text(
            normalized_bridge.get("next_poll_hint"),
            normalized_contract.get("next_poll_hint"),
        ),
        "blocking_key": first_nonempty_text(
            normalized_bridge.get("blocking_key"),
            normalized_contract.get("blocking_key"),
        ),
        "bridge_kind": first_nonempty_text(
            normalized_bridge.get("bridge_kind"),
            normalized_contract.get("bridge_kind"),
        ),
        "canonical_coverage_key": first_nonempty_text(
            normalized_bridge.get("canonical_coverage_key"),
            normalized_contract.get("coverage_key"),
        ),
        "canonical_template_id": first_nonempty_text(
            normalized_bridge.get("canonical_template_id"),
            normalized_contract.get("template_id"),
        ),
        "lineage_bridge_coverage_key": first_nonempty_text(
            normalized_bridge.get("source_lineage_bridge_coverage_key"),
            normalized_bridge.get("coverage_key"),
            normalized_bridge.get("lineage_bridge_coverage_key"),
        ),
        "lineage_bridge_template_id": first_nonempty_text(
            normalized_bridge.get("source_lineage_bridge_template_id"),
            normalized_bridge.get("template_id"),
            normalized_bridge.get("lineage_bridge_template_id"),
        ),
        "source_lineage_bridge_coverage_key": first_nonempty_text(
            normalized_bridge.get("source_lineage_bridge_coverage_key"),
            normalized_bridge.get("coverage_key"),
            normalized_bridge.get("lineage_bridge_coverage_key"),
        ),
        "source_lineage_bridge_template_id": first_nonempty_text(
            normalized_bridge.get("source_lineage_bridge_template_id"),
            normalized_bridge.get("template_id"),
            normalized_bridge.get("lineage_bridge_template_id"),
        ),
        "resolution_coverage_aliases": resolution_coverage_aliases,
        "resolution_coverage_keys": list(resolution_coverage_aliases),
        "resolution_template_aliases": resolution_template_aliases,
        "resolution_template_ids": list(resolution_template_aliases),
        "lineage_bridge_coverage_families": list(normalized_bridge.get("lineage_bridge_coverage_families", []))
        if isinstance(normalized_bridge.get("lineage_bridge_coverage_families"), list)
        else [],
        "lineage_bridge_template_families": list(normalized_bridge.get("lineage_bridge_template_families", []))
        if isinstance(normalized_bridge.get("lineage_bridge_template_families"), list)
        else [],
        "bridge_coverage_families": list(normalized_bridge.get("lineage_bridge_coverage_families", []))
        if isinstance(normalized_bridge.get("lineage_bridge_coverage_families"), list)
        else [],
        "bridge_template_families": list(normalized_bridge.get("lineage_bridge_template_families", []))
        if isinstance(normalized_bridge.get("lineage_bridge_template_families"), list)
        else [],
        "lineage_bridge_resolution_coverage_aliases": list(
            normalized_bridge.get("lineage_bridge_resolution_coverage_aliases", [])
        )
        if isinstance(normalized_bridge.get("lineage_bridge_resolution_coverage_aliases"), list)
        else [],
        "lineage_bridge_resolution_coverage_keys": list(
            normalized_bridge.get("lineage_bridge_resolution_coverage_aliases", [])
        )
        if isinstance(normalized_bridge.get("lineage_bridge_resolution_coverage_aliases"), list)
        else [],
        "lineage_bridge_resolution_template_aliases": list(
            normalized_bridge.get("lineage_bridge_resolution_template_aliases", [])
        )
        if isinstance(normalized_bridge.get("lineage_bridge_resolution_template_aliases"), list)
        else [],
        "lineage_bridge_resolution_template_ids": list(
            normalized_bridge.get("lineage_bridge_resolution_template_aliases", [])
        )
        if isinstance(normalized_bridge.get("lineage_bridge_resolution_template_aliases"), list)
        else [],
        "bridge_resolution_coverage_aliases": list(
            normalized_bridge.get("lineage_bridge_resolution_coverage_aliases", [])
        )
        if isinstance(normalized_bridge.get("lineage_bridge_resolution_coverage_aliases"), list)
        else [],
        "bridge_resolution_coverage_keys": list(
            normalized_bridge.get("lineage_bridge_resolution_coverage_aliases", [])
        )
        if isinstance(normalized_bridge.get("lineage_bridge_resolution_coverage_aliases"), list)
        else [],
        "bridge_resolution_template_aliases": list(
            normalized_bridge.get("lineage_bridge_resolution_template_aliases", [])
        )
        if isinstance(normalized_bridge.get("lineage_bridge_resolution_template_aliases"), list)
        else [],
        "bridge_resolution_template_ids": list(
            normalized_bridge.get("lineage_bridge_resolution_template_aliases", [])
        )
        if isinstance(normalized_bridge.get("lineage_bridge_resolution_template_aliases"), list)
        else [],
        "lineage_bridge": dict(normalized_bridge),
        "bridge": dict(normalized_bridge),
    }
    if not lineage["lineage_parent_run_id"] and lineage["parent_run_id"]:
        lineage["lineage_parent_run_id"] = lineage["parent_run_id"]
    if not has_summary_value(lineage.get("coverage_key")) or not has_summary_value(lineage.get("bridge")):
        return {}
    return lineage


def normalize_self_iterate_execute_decision_contract(
    value: Any,
    extra_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    extra = extra_meta if isinstance(extra_meta, dict) else {}
    contract = dict(value) if isinstance(value, dict) else {}
    extra_basis = backfill_self_iterate_execute_decision_basis(
        extra,
        dict(extra.get("decision_basis", {})) if isinstance(extra.get("decision_basis"), dict) else {},
    )
    contract_basis = backfill_self_iterate_execute_decision_basis(
        contract,
        dict(contract.get("decision_basis", {})) if isinstance(contract.get("decision_basis"), dict) else {},
    )
    if not contract and not has_self_iterate_execute_noop_signal(extra, contract_basis or extra_basis):
        return {}
    inferred_reason_code = infer_self_iterate_execute_noop_reason(extra, contract_basis or extra_basis)
    explicit_reason_code = first_nonempty_text(
        contract.get("reason_code"),
        contract.get("decision_reason"),
        contract.get("noop_reason_code"),
        contract_basis.get("reason_code"),
        contract_basis.get("decision_reason"),
        contract_basis.get("noop_reason_code"),
        extra.get("reason_code"),
        extra.get("decision_reason"),
        extra.get("noop_reason_code"),
        extra_basis.get("reason_code"),
        extra_basis.get("decision_reason"),
        extra_basis.get("noop_reason_code"),
        inferred_reason_code,
    )
    if (
        inferred_reason_code
        and explicit_reason_code
        and explicit_reason_code not in SELF_ITERATE_EXECUTE_NOOP_REASON_CODES
        and not explicit_reason_code.startswith(("codex_", "builtin_patch_"))
    ):
        explicit_reason_code = inferred_reason_code
    explicit_decision = first_nonempty_text(
        contract.get("decision"),
        contract_basis.get("decision"),
        extra.get("decision"),
        extra_basis.get("decision"),
    ).lower()
    prefer_execute_noop = should_prefer_self_iterate_execute_noop_decision(
        extra,
        contract_basis or extra_basis,
        reason_code=explicit_reason_code or inferred_reason_code,
    )
    if explicit_decision and explicit_decision != "noop" and not prefer_execute_noop:
        return {}
    if not explicit_reason_code or explicit_reason_code not in SELF_ITERATE_EXECUTE_NOOP_REASON_CODES:
        return {}

    basis = backfill_self_iterate_execute_decision_basis(extra, contract_basis)
    for key in SELF_ITERATE_EXECUTE_DECISION_BASIS_OPTIONAL_KEYS:
        if key in extra_basis and (key not in basis or basis.get(key) in ("", None, {}, [])):
            basis[key] = extra_basis.get(key)
    for key in SELF_ITERATE_EXECUTE_DECISION_BASIS_OPTIONAL_KEYS:
        if key not in basis and key in extra:
            basis[key] = extra.get(key)
    basis["decision"] = "noop"
    basis["outcome"] = "noop"
    basis["reason_code"] = explicit_reason_code
    basis["decision_reason"] = first_nonempty_text(basis.get("decision_reason"), extra.get("decision_reason"), explicit_reason_code)
    basis["noop_reason_code"] = first_nonempty_text(basis.get("noop_reason_code"), extra.get("noop_reason_code"), explicit_reason_code)

    normalized: Dict[str, Any] = {
        "contract_version": normalize_finish_nonnegative_int(first_nonempty_text(contract.get("contract_version"), "1")),
        "decision": "noop",
        "outcome": "noop",
        "decision_reason": first_nonempty_text(contract.get("decision_reason"), extra.get("decision_reason"), explicit_reason_code),
        "reason_code": explicit_reason_code,
        "noop_reason_code": first_nonempty_text(contract.get("noop_reason_code"), extra.get("noop_reason_code"), explicit_reason_code),
        "trigger_source": first_nonempty_text(contract.get("trigger_source"), extra.get("trigger_source"), "self_iterate"),
        "source_cursor": first_nonempty_text(
            contract.get("source_cursor"),
            extra.get("source_cursor"),
            extra.get("plan_path"),
            f"self_iterate_execute:{explicit_reason_code}:source",
        ),
        "handled_cursor": first_nonempty_text(
            contract.get("handled_cursor"),
            extra.get("handled_cursor"),
            extra.get("execute_path"),
            f"self_iterate_execute:{explicit_reason_code}:handled",
        ),
        "next_poll_hint": first_nonempty_text(
            contract.get("next_poll_hint"),
            extra.get("next_poll_hint"),
            extra.get("next_check_hint"),
            extra.get("next_check_at"),
            SELF_ITERATE_EXECUTE_NEXT_TRIGGER,
        ),
        "blocking_key": first_nonempty_text(contract.get("blocking_key"), extra.get("blocking_key"), explicit_reason_code),
        "next_expected_trigger": first_nonempty_text(
            contract.get("next_expected_trigger"),
            extra.get("next_expected_trigger"),
            extra.get("next_stage_hint"),
            SELF_ITERATE_EXECUTE_NEXT_TRIGGER,
        ),
    }
    run_id = first_nonempty_text(contract.get("run_id"), extra.get("run_id"))
    handoff_token = first_nonempty_text(
        contract.get("handoff_token"),
        contract.get("resume_token"),
        extra.get("handoff_token"),
        extra.get("resume_token"),
        f"{run_id}:{normalized['next_expected_trigger']}" if run_id else normalized["next_expected_trigger"],
    )
    normalized["handoff_token"] = handoff_token
    normalized["resume_token"] = handoff_token
    normalized["decision_basis"] = basis
    return normalized


def normalize_self_iterate_report_decision_contract(
    value: Any,
    extra_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    extra = extra_meta if isinstance(extra_meta, dict) else {}
    contract = dict(value) if isinstance(value, dict) else {}
    if not contract and not any(
        key in extra
        for key in (
            "decision",
            "reason_code",
            "next_expected_trigger",
            "wake_source",
            "recommended_sleep_ms",
            "decision_basis",
            "wake_contract",
        )
    ):
        return {}

    def _has_contract_value(candidate: Any) -> bool:
        return isinstance(candidate, bool) or has_summary_value(candidate)

    for key in SELF_ITERATE_REPORT_DECISION_CONTRACT_OPTIONAL_KEYS:
        if key in extra and (key not in contract or not _has_contract_value(contract.get(key))):
            contract[key] = extra.get(key)
    if "contract_version" not in contract and contract:
        contract["contract_version"] = 1

    wake_contract = contract.get("wake_contract") if isinstance(contract.get("wake_contract"), dict) else {}
    if not wake_contract and isinstance(extra.get("wake_contract"), dict):
        wake_contract = dict(extra.get("wake_contract") or {})
    if wake_contract:
        contract["wake_contract"] = dict(wake_contract)

    basis = dict(contract.get("decision_basis", {})) if isinstance(contract.get("decision_basis"), dict) else {}
    extra_basis = dict(extra.get("decision_basis", {})) if isinstance(extra.get("decision_basis"), dict) else {}
    for key in SELF_ITERATE_REPORT_DECISION_BASIS_KEYS:
        if key in extra_basis and (key not in basis or not _has_contract_value(basis.get(key))):
            basis[key] = extra_basis.get(key)
    if not basis:
        for key in SELF_ITERATE_REPORT_DECISION_BASIS_KEYS:
            candidate = contract.get(key) if key in contract else extra.get(key)
            if _has_contract_value(candidate):
                basis[key] = candidate
    if basis:
        contract["decision_basis"] = dict(basis)

    normalized: Dict[str, Any] = {}
    for key in SELF_ITERATE_REPORT_DECISION_CONTRACT_OPTIONAL_KEYS:
        if key not in contract:
            continue
        raw = contract.get(key)
        if key in {"contract_version", "recommended_sleep_ms"}:
            normalized[key] = normalize_finish_nonnegative_int(raw)
            continue
        if raw is None:
            normalized[key] = ""
        elif isinstance(raw, str):
            text = raw.strip()
            normalized[key] = text.lower() if key in {"decision", "outcome"} else text
        else:
            normalized[key] = raw
    if wake_contract:
        normalized["wake_contract"] = dict(wake_contract)
    if basis:
        normalized_basis: Dict[str, Any] = {}
        for key in SELF_ITERATE_REPORT_DECISION_BASIS_KEYS:
            if key not in basis:
                continue
            raw = basis.get(key)
            if key == "recommended_sleep_ms":
                normalized_basis[key] = normalize_finish_nonnegative_int(raw)
                continue
            if raw is None:
                normalized_basis[key] = ""
            elif isinstance(raw, str):
                text = raw.strip()
                normalized_basis[key] = text.lower() if key in {"decision", "outcome"} else text
            else:
                normalized_basis[key] = raw
        if normalized_basis:
            normalized["decision_basis"] = normalized_basis
    normalized_basis = normalized.get("decision_basis", {}) if isinstance(normalized.get("decision_basis"), dict) else {}
    for key in (
        "decision",
        "outcome",
        "reason_code",
        "decision_reason",
        "next_expected_trigger",
        "wake_source",
        "recommended_sleep_ms",
        "terminal_stage",
    ):
        if key in normalized and _has_contract_value(normalized.get(key)):
            continue
        candidate = normalized_basis.get(key)
        if _has_contract_value(candidate):
            normalized[key] = candidate
    normalized_wake_contract = normalized.get("wake_contract", {}) if isinstance(normalized.get("wake_contract"), dict) else {}
    for key in ("wake_source", "recommended_sleep_ms", "resume_token", "next_expected_event_ts"):
        if key in normalized and _has_contract_value(normalized.get(key)):
            continue
        candidate = normalized_wake_contract.get(key)
        if _has_contract_value(candidate):
            normalized[key] = candidate
    if not any(
        _has_contract_value(normalized.get(key))
        for key in ("decision", "reason_code", "next_expected_trigger", "wake_source", "recommended_sleep_ms")
    ):
        return {}
    return normalized


def first_nonempty_text(*values: Any) -> str:
    for value in values:
        if isinstance(value, (list, tuple, set)):
            nested = first_nonempty_text(*list(value))
            if nested:
                return nested
            continue
        text = str(value or "").strip()
        if text:
            return text
    return ""


def coerce_int_like(value: Any) -> Optional[int]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return int(text)
    except Exception:
        return None


def coerce_bool_like(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value in (0, 1):
            return bool(value)
        return None
    text = str(value or "").strip().lower()
    if not text:
        return None
    if text in {"true", "1", "yes", "y", "on"}:
        return True
    if text in {"false", "0", "no", "n", "off"}:
        return False
    return None


def normalize_schedulable_contract(value: Any, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta_source = dict(meta or {}) if isinstance(meta, dict) else {}
    source = dict(value or {}) if isinstance(value, dict) else {}
    if not source and isinstance(meta_source.get("schedulable_contract"), dict):
        source = dict(meta_source.get("schedulable_contract") or {})

    def _coerce_retry_after(candidate: Dict[str, Any]) -> Optional[int]:
        for key in ("retry_after_seconds", "backoff_seconds"):
            if key not in candidate:
                continue
            value = coerce_int_like(candidate.get(key))
            if value is not None:
                return value
        return None

    def _has_blocking_context(candidate: Dict[str, Any]) -> bool:
        if not isinstance(candidate, dict) or not candidate:
            return False
        decision = str(candidate.get("decision", "") or "").strip().lower()
        outcome = str(candidate.get("outcome", "") or "").strip().lower()
        if decision == "deferred" or outcome == "blocked":
            return True
        if first_nonempty_text(
            candidate.get("blocking_key"),
            candidate.get("dependency_name"),
            candidate.get("skip_reason_family"),
        ):
            return True
        return _coerce_retry_after(candidate) is not None

    blocking_context = _has_blocking_context(meta_source) or _has_blocking_context(source)
    expanded_sources: List[Dict[str, Any]] = []
    for candidate in (source, meta_source):
        if not isinstance(candidate, dict) or not candidate:
            continue
        nested_schedulable = (
            candidate.get("schedulable_contract")
            if isinstance(candidate.get("schedulable_contract"), dict)
            else {}
        )
        if nested_schedulable:
            expanded_sources.append(dict(nested_schedulable))
        expanded_sources.append(dict(candidate))
        for nested_key in SCHEDULABLE_CONTRACT_NESTED_SOURCE_KEYS:
            nested_value = candidate.get(nested_key)
            if isinstance(nested_value, dict) and nested_value:
                expanded_sources.append(dict(nested_value))
        consumed_input = candidate.get("consumed_input")
        if isinstance(consumed_input, dict) and consumed_input:
            expanded_sources.append(dict(consumed_input))
            nested_receipt = consumed_input.get("stage_receipt") if isinstance(consumed_input.get("stage_receipt"), dict) else {}
            if nested_receipt:
                expanded_sources.append(dict(nested_receipt))
        consumed_inputs = candidate.get("consumed_inputs") if isinstance(candidate.get("consumed_inputs"), list) else []
        for item in consumed_inputs:
            if not isinstance(item, dict) or not item:
                continue
            expanded_sources.append(dict(item))
            nested_receipt = item.get("stage_receipt") if isinstance(item.get("stage_receipt"), dict) else {}
            if nested_receipt:
                expanded_sources.append(dict(nested_receipt))
    if not expanded_sources and not blocking_context and not any(
        key in meta_source for key in SCHEDULABLE_CONTRACT_OPTIONAL_KEYS[1:]
    ):
        return {}
    if not expanded_sources:
        expanded_sources = [meta_source]

    def _first_from_sources(*keys: str) -> str:
        values: List[Any] = []
        for candidate in expanded_sources:
            for key in keys:
                values.append(candidate.get(key))
        return first_nonempty_text(*values)

    queue_exhausted = None
    for candidate in expanded_sources:
        if "queue_exhausted" not in candidate:
            continue
        queue_exhausted = coerce_bool_like(candidate.get("queue_exhausted"))
        if queue_exhausted is not None:
            break
    retry_after_seconds = None
    for candidate in expanded_sources:
        retry_after_seconds = _coerce_retry_after(candidate)
        if retry_after_seconds is not None:
            break
    blocking_key = _first_from_sources("blocking_key")
    if not blocking_key and blocking_context:
        blocking_key = _first_from_sources("reason_code", "issue_key", "skip_reason_family")
    resolved_stage = _first_from_sources("stage")
    artifact_key = _first_from_sources("artifact_key", "confirmed_artifact_kind", "confirmed_artifact_name")
    restart_stage = _first_from_sources("restart_stage")
    if not restart_stage and blocking_context:
        restart_stage = _first_from_sources("next_stage", "stage_transition_target", "expected_next_stage")
    normalized: Dict[str, Any] = {
        "contract_kind": _first_from_sources("contract_kind") or SCHEDULABLE_CONTRACT_KIND,
        "stage": resolved_stage,
        "artifact_key": artifact_key,
        "next_stage": _first_from_sources("next_stage", "stage_transition_target", "expected_next_stage"),
        "restart_stage": restart_stage,
        "input_watermark": _first_from_sources(
            "input_watermark",
            "source_input_watermark",
            "board_watermark",
        )
        or _first_from_sources(
            "source_cursor",
            "observed_at",
            "checked_at",
        ),
        "consumed_through": _first_from_sources(
            "consumed_through",
            "handled_cursor",
            "handled_watermark",
        )
        or _first_from_sources(
            "completion_token",
            "previous_completion_token",
        )
        or _first_from_sources(
            "source_cursor",
            "source_path",
        ),
        "blocking_key": blocking_key,
        "dependency_name": _first_from_sources("dependency_name"),
        "next_eligible_at": _first_from_sources(
            "next_eligible_at",
            "next_retry_at",
        )
        or _first_from_sources(
            "next_expected_event_ts",
            "next_check_hint",
        ),
        "wake_source": _first_from_sources("wake_source"),
        "watchdog_repair_policy": _first_from_sources("watchdog_repair_policy"),
    }
    if blocking_context:
        normalized.setdefault("artifact_key", "")
        normalized.setdefault("restart_stage", "")
        normalized.setdefault("blocking_key", "")
        normalized.setdefault("dependency_name", "")
        normalized.setdefault("next_eligible_at", "")
        normalized.setdefault("wake_source", "")
        normalized.setdefault("watchdog_repair_policy", "")
    if queue_exhausted is not None:
        normalized["queue_exhausted"] = queue_exhausted
    if retry_after_seconds is not None or blocking_context:
        normalized["retry_after_seconds"] = retry_after_seconds
    has_signal = any(
        key in normalized and (has_summary_value(normalized.get(key)) or key == "retry_after_seconds")
        for key in (
            "artifact_key",
            "next_stage",
            "restart_stage",
            "input_watermark",
            "consumed_through",
            "queue_exhausted",
            "blocking_key",
            "dependency_name",
            "next_eligible_at",
            "retry_after_seconds",
            "wake_source",
            "watchdog_repair_policy",
        )
    )
    return normalized if has_signal else {}


def normalize_receipt_handoff_contract(value: Any, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta_source = dict(meta or {}) if isinstance(meta, dict) else {}
    source = dict(value or {}) if isinstance(value, dict) else {}
    nested_meta = (
        meta_source.get(RECEIPT_HANDOFF_CONTRACT_KIND)
        if isinstance(meta_source.get(RECEIPT_HANDOFF_CONTRACT_KIND), dict)
        else {}
    )
    expanded_sources: List[Dict[str, Any]] = []
    for candidate in (source, nested_meta, meta_source):
        if isinstance(candidate, dict) and candidate:
            expanded_sources.append(dict(candidate))

    def _first(*keys: str) -> str:
        values: List[Any] = []
        for candidate in expanded_sources:
            for key in keys:
                values.append(candidate.get(key))
        return first_nonempty_text(*values)

    explicit_stage_transition_ready = None
    for candidate in expanded_sources:
        value = candidate.get("stage_transition_ready")
        if isinstance(value, bool):
            explicit_stage_transition_ready = value
            break

    receipt_id = _first("receipt_id")
    evidence_hash = _first("evidence_hash")
    receipt_kind = _first("receipt_kind", "envelope_kind", "snapshot_kind", "coverage_key")
    receipt_path = _first(
        "receipt_path",
        "stage_receipt_path",
        "shared_verdict_receipt_path",
        "failure_receipt_path",
        "source_path",
        "path",
    )
    stage = _first("stage")
    next_stage = _first("next_stage", "stage_transition_target")
    input_watermark = _first("input_watermark", "source_input_watermark", "board_watermark")
    stable_since = _first(
        "stable_since",
        "window_ended_at",
        "observed_at",
        "heartbeat_at",
        "entered_at",
        "input_watermark",
        "source_input_watermark",
    )
    if not evidence_hash and any(
        has_summary_value(item)
        for item in (receipt_path, stage, next_stage, input_watermark, receipt_kind)
    ):
        seed = {
            "receipt_kind": receipt_kind,
            "receipt_path": receipt_path,
            "stage": stage,
            "next_stage": next_stage,
            "input_watermark": input_watermark,
        }
        evidence_hash = hashlib.sha256(
            json.dumps(seed, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:24]
    if not receipt_id and evidence_hash:
        run_scope = _first("run_id") or "run"
        receipt_id = f"{run_scope}:{stage or 'unknown'}:{receipt_kind or 'receipt'}:{evidence_hash[:16]}"
    baseline_receipt_id = _first("baseline_receipt_id") or receipt_id
    baseline_receipt_path = _first("baseline_receipt_path") or receipt_path
    baseline_receipt_kind = _first("baseline_receipt_kind") or receipt_kind
    baseline_stage = _first("baseline_stage") or stage
    baseline_evidence_hash = _first("baseline_evidence_hash") or evidence_hash
    baseline_receipt_relation = _first("baseline_receipt_relation")
    if not baseline_receipt_relation:
        baseline_receipt_relation = (
            "self_receipt"
            if (
                baseline_receipt_id
                and receipt_id
                and baseline_receipt_id == receipt_id
            )
            or (
                baseline_receipt_path
                and receipt_path
                and baseline_receipt_path == receipt_path
            )
            else "upstream_receipt"
        )
    baseline_reuse_strategy = _first("baseline_reuse_strategy")
    if not baseline_reuse_strategy:
        baseline_reuse_strategy = (
            "reuse_baseline_receipt"
            if baseline_receipt_relation == "self_receipt"
            else "delta_validate_rerun"
        )
    elif baseline_reuse_strategy == "self_receipt":
        baseline_reuse_strategy = "reuse_baseline_receipt"
    elif baseline_reuse_strategy == "upstream_receipt":
        baseline_reuse_strategy = "delta_validate_rerun"
    has_signal = any(
        has_summary_value(value)
        for value in (
            receipt_id,
            evidence_hash,
            input_watermark,
            stable_since,
            receipt_path,
            stage,
            baseline_receipt_id,
            baseline_receipt_path,
            baseline_evidence_hash,
        )
    )
    if explicit_stage_transition_ready is not None:
        has_signal = True
    if not has_signal:
        return {}
    normalized: Dict[str, Any] = {
        "contract_kind": _first("contract_kind") or RECEIPT_HANDOFF_CONTRACT_KIND,
        "receipt_id": receipt_id,
        "receipt_kind": receipt_kind,
        "receipt_path": receipt_path,
        "stage": stage,
        "next_stage": next_stage,
        "input_watermark": input_watermark or stable_since,
        "stable_since": stable_since,
        "evidence_hash": evidence_hash,
        "baseline_receipt_id": baseline_receipt_id,
        "baseline_receipt_path": baseline_receipt_path,
        "baseline_receipt_kind": baseline_receipt_kind,
        "baseline_stage": baseline_stage,
        "baseline_evidence_hash": baseline_evidence_hash,
        "baseline_receipt_relation": baseline_receipt_relation,
        "baseline_reuse_strategy": baseline_reuse_strategy,
        "artifact_key": _first("artifact_key", "confirmed_artifact_kind", "confirmed_artifact_name"),
        "restart_stage": _first("restart_stage"),
        "blocking_key": _first("blocking_key"),
        "dependency_name": _first("dependency_name"),
        "next_eligible_at": _first(
            "next_eligible_at",
            "next_retry_at",
            "next_expected_event_ts",
            "next_check_hint",
        ),
        "wake_source": _first("wake_source"),
        "watchdog_repair_policy": _first("watchdog_repair_policy"),
    }
    retry_after_seconds = None
    for candidate in expanded_sources:
        for key in ("retry_after_seconds", "backoff_seconds"):
            if key not in candidate:
                continue
            retry_after_seconds = coerce_int_like(candidate.get(key))
            if retry_after_seconds is not None:
                break
        if retry_after_seconds is not None:
            break
    if retry_after_seconds is not None:
        normalized["retry_after_seconds"] = retry_after_seconds
    if explicit_stage_transition_ready is not None:
        normalized["stage_transition_ready"] = explicit_stage_transition_ready
    return {
        key: value
        for key, value in normalized.items()
        if value not in ("", None, [], {})
    }


def unique_text_list(values: List[Any]) -> List[str]:
    seen = set()
    normalized: List[str] = []
    for item in values:
        text = normalize_template_key(item)
        if not text or text in seen:
            continue
        seen.add(text)
        normalized.append(text)
    return normalized


def normalize_contract_family_list(values: Any) -> List[str]:
    if isinstance(values, (str, bytes)):
        raw_values = [values]
    elif isinstance(values, (list, tuple, set)):
        raw_values = list(values)
    else:
        raw_values = []
    return unique_text_list(raw_values)


def extract_contract_families_from_evidence(
    entries: Any,
    *,
    present_only: bool = False,
) -> List[str]:
    if not isinstance(entries, list):
        return []
    families: List[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        source_kind = normalize_template_key(entry.get("source_kind", ""))
        source_path = normalize_template_key(entry.get("source_path", ""))
        missing_reason = normalize_template_key(entry.get("missing_reason", ""))
        if present_only and (
            source_kind == "missing"
            or (not source_path and missing_reason)
        ):
            continue
        entry_families = normalize_contract_family_list(entry.get("coverage_families", []))
        if not entry_families:
            entry_families = normalize_contract_family_list(
                [
                    entry.get("canonical_coverage_key", ""),
                    entry.get("coverage_key", ""),
                ]
            )
        families.extend(entry_families)
    return unique_text_list(families)


def build_contract_status_summary(
    *,
    expected_families: Any,
    present_families: Any,
    schedulable_contract: Any = None,
    mapping_blocked_only: bool = False,
    gap_bucket: Any = "",
    gap_bucket_summary: Any = None,
) -> Dict[str, Any]:
    expected_contract_families = normalize_contract_family_list(expected_families)
    present_contract_families = normalize_contract_family_list(present_families)
    missing_contract_families = [
        family
        for family in expected_contract_families
        if family not in set(present_contract_families)
    ]
    schedulable_contract_present = (
        bool(schedulable_contract)
        if isinstance(schedulable_contract, bool)
        else bool(normalize_schedulable_contract(schedulable_contract))
    )
    summary = {
        "expected_contract_families": expected_contract_families,
        "present_contract_families": present_contract_families,
        "missing_contract_families": missing_contract_families,
        "mapping_blocked_only": bool(
            mapping_blocked_only
            and expected_contract_families
            and not missing_contract_families
        ),
        "schedulable_contract_present": schedulable_contract_present,
    }
    normalized_gap_bucket_summary = normalize_gap_bucket_summary(
        gap_bucket_summary,
        fallback_gap_bucket=gap_bucket,
    )
    summary["gap_bucket"] = normalize_gap_bucket(
        normalized_gap_bucket_summary.get("primary_bucket", "")
        if normalized_gap_bucket_summary
        else gap_bucket
    )
    if normalized_gap_bucket_summary:
        summary["gap_bucket_summary"] = normalized_gap_bucket_summary
    return summary


def normalize_gap_bucket(value: Any) -> str:
    normalized = str(value or "").strip()
    return normalized if normalized in GAP_BUCKET_ORDER else ""


def normalize_gap_bucket_list(values: Any) -> List[str]:
    normalized_values = values if isinstance(values, (list, tuple, set)) else [values]
    return [
        bucket
        for bucket in GAP_BUCKET_ORDER
        if any(normalize_gap_bucket(value) == bucket for value in normalized_values)
    ]


def normalize_gap_bucket_reason_counts(value: Any) -> Dict[str, int]:
    if not isinstance(value, dict):
        return {}
    normalized: Dict[str, int] = {}
    for key, raw_count in value.items():
        normalized_key = str(key or "").strip()
        if not normalized_key:
            continue
        try:
            count = int(raw_count or 0)
        except Exception:
            count = 0
        if count <= 0:
            continue
        normalized[normalized_key] = count
    return dict(sorted(normalized.items()))


def normalize_gap_bucket_samples(value: Any) -> List[Dict[str, Any]]:
    if not isinstance(value, list):
        return []
    normalized: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, dict):
            continue
        sample = dict(item)
        sample_gap_bucket = normalize_gap_bucket(
            sample.get("gap_bucket")
            or sample.get("binding_gap_class")
        )
        if sample_gap_bucket:
            sample["gap_bucket"] = sample_gap_bucket
        blocking_signature = first_nonempty_text(sample.get("blocking_signature"))
        if blocking_signature:
            sample["blocking_signature"] = blocking_signature
        dedupe_key = first_nonempty_text(
            sample.get("fingerprint"),
            sample.get("blocking_signature"),
            sample.get("proposed_template_id"),
            sample.get("proposed_primary_coverage_key"),
            sample.get("reason_code"),
            sample.get("headline"),
        )
        if dedupe_key and dedupe_key in seen:
            continue
        if dedupe_key:
            seen.add(dedupe_key)
        normalized.append(sample)
    return normalized


def normalize_gap_bucket_blocking_signatures(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    return unique_text_list([str(item).strip() for item in value if str(item).strip()])


def normalize_gap_bucket_layer(
    value: Any,
    *,
    fallback_bucket: Any = "",
) -> Dict[str, Any]:
    source = value if isinstance(value, dict) else {}
    gap_bucket = normalize_gap_bucket(source.get("gap_bucket") or fallback_bucket)
    if not gap_bucket:
        return {}
    return {
        "gap_bucket": gap_bucket,
        "count": max(0, int(source.get("count", 0) or 0)),
        "reason_counts": normalize_gap_bucket_reason_counts(source.get("reason_counts")),
        "representative_samples": normalize_gap_bucket_samples(source.get("representative_samples")),
        "coverage_drafts": normalize_gap_bucket_samples(source.get("coverage_drafts")),
        "blocking_signatures": normalize_gap_bucket_blocking_signatures(source.get("blocking_signatures")),
    }


def normalize_gap_bucket_summary(
    value: Any,
    *,
    fallback_gap_bucket: Any = "",
) -> Dict[str, Any]:
    source = value if isinstance(value, dict) else {}
    raw_layers = source.get("layers")
    layers_by_bucket: Dict[str, Dict[str, Any]] = {}
    if isinstance(raw_layers, list):
        for item in raw_layers:
            normalized_layer = normalize_gap_bucket_layer(item)
            bucket = normalized_layer.get("gap_bucket", "")
            if bucket:
                layers_by_bucket[bucket] = normalized_layer
    raw_bucket_counts = source.get("bucket_counts") if isinstance(source.get("bucket_counts"), dict) else {}
    bucket_counts = {
        bucket: max(
            0,
            int(
                raw_bucket_counts.get(bucket, 0)
                or (layers_by_bucket.get(bucket, {}) if isinstance(layers_by_bucket.get(bucket, {}), dict) else {}).get("count", 0)
                or 0
            ),
        )
        for bucket in GAP_BUCKET_ORDER
    }
    normalized_layers: List[Dict[str, Any]] = []
    aggregated_representative_samples: List[Dict[str, Any]] = []
    aggregated_coverage_drafts: List[Dict[str, Any]] = []
    aggregated_blocking_signatures: List[str] = []
    for bucket in GAP_BUCKET_ORDER:
        normalized_layer = layers_by_bucket.get(bucket) or normalize_gap_bucket_layer(
            {
                "gap_bucket": bucket,
                "count": bucket_counts.get(bucket, 0),
                "reason_counts": {},
                "representative_samples": [],
                "coverage_drafts": [],
                "blocking_signatures": [],
            },
            fallback_bucket=bucket,
        )
        normalized_layer["count"] = bucket_counts.get(bucket, 0)
        normalized_layers.append(normalized_layer)
        aggregated_representative_samples.extend(
            [dict(item) for item in normalized_layer.get("representative_samples", []) if isinstance(item, dict)]
        )
        aggregated_coverage_drafts.extend(
            [dict(item) for item in normalized_layer.get("coverage_drafts", []) if isinstance(item, dict)]
        )
        aggregated_blocking_signatures.extend(normalized_layer.get("blocking_signatures", []))
    active_buckets = [bucket for bucket in GAP_BUCKET_ORDER if int(bucket_counts.get(bucket, 0) or 0) > 0]
    primary_bucket = normalize_gap_bucket(source.get("primary_bucket"))
    if not primary_bucket:
        primary_bucket = active_buckets[0] if active_buckets else normalize_gap_bucket(fallback_gap_bucket)
    representative_samples = normalize_gap_bucket_samples(
        source.get("representative_samples")
        if isinstance(source.get("representative_samples"), list)
        else aggregated_representative_samples
    )
    coverage_drafts = normalize_gap_bucket_samples(
        source.get("coverage_drafts")
        if isinstance(source.get("coverage_drafts"), list)
        else aggregated_coverage_drafts
    )
    blocking_signatures = normalize_gap_bucket_blocking_signatures(
        source.get("blocking_signatures")
        if isinstance(source.get("blocking_signatures"), list)
        else aggregated_blocking_signatures
    )
    normalized_summary = {
        "bucket_order": list(GAP_BUCKET_ORDER),
        "bucket_counts": bucket_counts,
        "active_buckets": active_buckets,
        "primary_bucket": primary_bucket,
        "layers": normalized_layers,
        "representative_samples": representative_samples,
        "coverage_drafts": coverage_drafts,
        "blocking_signatures": blocking_signatures,
    }
    if not primary_bucket and not active_buckets and not representative_samples and not coverage_drafts and not blocking_signatures:
        return {}
    return normalized_summary


def merge_gap_bucket_summaries(
    values: Any,
    *,
    fallback_gap_bucket: Any = "",
) -> Dict[str, Any]:
    raw_values = values if isinstance(values, (list, tuple, set)) else [values]
    layers_by_bucket: Dict[str, Dict[str, Any]] = {
        bucket: {
            "gap_bucket": bucket,
            "count": 0,
            "reason_counts": {},
            "representative_samples": [],
            "coverage_drafts": [],
            "blocking_signatures": [],
        }
        for bucket in GAP_BUCKET_ORDER
    }
    primary_candidates: List[str] = []
    saw_summary = False
    for value in raw_values:
        source = value if isinstance(value, dict) else {}
        candidate_summary = (
            source.get("gap_bucket_summary")
            if isinstance(source.get("gap_bucket_summary"), dict)
            else source
            if any(key in source for key in ("primary_bucket", "bucket_counts", "layers"))
            else value
        )
        source_fallback_bucket = ""
        if isinstance(source, dict):
            source_fallback_bucket = first_nonempty_text(
                source.get("gap_bucket"),
                fallback_gap_bucket,
            )
        summary = normalize_gap_bucket_summary(
            candidate_summary,
            fallback_gap_bucket=source_fallback_bucket or fallback_gap_bucket,
        )
        if not summary:
            continue
        saw_summary = True
        primary_bucket = normalize_gap_bucket(summary.get("primary_bucket"))
        if primary_bucket:
            primary_candidates.append(primary_bucket)
        for bucket in GAP_BUCKET_ORDER:
            layer = normalize_gap_bucket_layer(
                next(
                    (
                        item
                        for item in summary.get("layers", [])
                        if isinstance(item, dict) and normalize_gap_bucket(item.get("gap_bucket")) == bucket
                    ),
                    {"gap_bucket": bucket},
                ),
                fallback_bucket=bucket,
            )
            destination = layers_by_bucket[bucket]
            destination["count"] = int(destination.get("count", 0) or 0) + int(layer.get("count", 0) or 0)
            merged_reason_counts = dict(destination.get("reason_counts", {}))
            for key, count in layer.get("reason_counts", {}).items():
                merged_reason_counts[key] = int(merged_reason_counts.get(key, 0) or 0) + int(count or 0)
            destination["reason_counts"] = dict(sorted(merged_reason_counts.items()))
            destination["representative_samples"] = normalize_gap_bucket_samples(
                list(destination.get("representative_samples", []))
                + list(layer.get("representative_samples", []))
            )
            destination["coverage_drafts"] = normalize_gap_bucket_samples(
                list(destination.get("coverage_drafts", []))
                + list(layer.get("coverage_drafts", []))
            )
            destination["blocking_signatures"] = normalize_gap_bucket_blocking_signatures(
                list(destination.get("blocking_signatures", []))
                + list(layer.get("blocking_signatures", []))
            )
    if not saw_summary:
        return {}
    merged_primary_bucket = next(
        (bucket for bucket in GAP_BUCKET_ORDER if bucket in primary_candidates),
        normalize_gap_bucket(fallback_gap_bucket),
    )
    return normalize_gap_bucket_summary(
        {
            "primary_bucket": merged_primary_bucket,
            "bucket_counts": {
                bucket: int((layers_by_bucket.get(bucket, {}) if isinstance(layers_by_bucket.get(bucket, {}), dict) else {}).get("count", 0) or 0)
                for bucket in GAP_BUCKET_ORDER
            },
            "layers": [dict(layers_by_bucket[bucket]) for bucket in GAP_BUCKET_ORDER],
            "representative_samples": [
                dict(item)
                for bucket in GAP_BUCKET_ORDER
                for item in layers_by_bucket[bucket].get("representative_samples", [])
                if isinstance(item, dict)
            ],
            "coverage_drafts": [
                dict(item)
                for bucket in GAP_BUCKET_ORDER
                for item in layers_by_bucket[bucket].get("coverage_drafts", [])
                if isinstance(item, dict)
            ],
            "blocking_signatures": [
                str(item).strip()
                for bucket in GAP_BUCKET_ORDER
                for item in layers_by_bucket[bucket].get("blocking_signatures", [])
                if str(item).strip()
            ],
        },
        fallback_gap_bucket=merged_primary_bucket or fallback_gap_bucket,
    )


def build_gap_bucket_handoff(
    value: Any,
    *,
    fallback_gap_bucket: Any = "",
) -> Dict[str, Any]:
    summary = merge_gap_bucket_summaries(
        [value],
        fallback_gap_bucket=fallback_gap_bucket,
    )
    if not summary:
        return {}
    primary_bucket = normalize_gap_bucket(
        summary.get("primary_bucket") or fallback_gap_bucket
    )
    return {
        "gap_bucket": primary_bucket,
        "gap_bucket_summary": summary,
        "gap_bucket_representative_samples": [
            dict(item)
            for item in summary.get("representative_samples", [])
            if isinstance(item, dict)
        ],
        "gap_bucket_coverage_drafts": [
            dict(item)
            for item in summary.get("coverage_drafts", [])
            if isinstance(item, dict)
        ],
        "gap_bucket_blocking_signatures": [
            str(item).strip()
            for item in summary.get("blocking_signatures", [])
            if str(item).strip()
        ],
    }


def evidence_signal_text(value: Any) -> str:
    if not isinstance(value, list):
        return ""
    parts: List[str] = []
    for item in value[:8]:
        if isinstance(item, dict):
            for key in ("message", "context", "level"):
                if has_summary_value(item.get(key)):
                    parts.append(squish_text(item.get(key), 240))
        elif has_summary_value(item):
            parts.append(squish_text(item, 240))
    return "\n".join(parts).lower()


def infer_target_collection_no_change_bridge(
    *,
    normalized_task: str,
    lowered_session_text: str,
    merged: Dict[str, Any],
    evidence_text: str,
) -> bool:
    fingerprint = str(merged.get("fingerprint", "")).strip()
    if fingerprint in TARGET_COLLECTION_NO_CHANGE_BRIDGE_FINGERPRINTS:
        return True
    target_collection_task = (
        normalized_task == "target_collection_intake"
        or "target_collection_intake" in lowered_session_text
    )
    if not target_collection_task:
        return False
    semantic_hint_parts = [
        squish_text(value, 320)
        for value in (
            merged.get("headline"),
            merged.get("title"),
            merged.get("suggestion"),
            merged.get("proposal"),
            merged.get("rationale"),
            merged.get("summary"),
            merged.get("context"),
            merged.get("source_context"),
            merged.get("decision_basis"),
            merged.get("comparison_context"),
            merged.get("compared_values"),
            merged.get("source_compared_values"),
            evidence_text,
        )
        if has_summary_value(value)
    ]
    semantic_hint_text = "\n".join(semantic_hint_parts).lower()
    text_has_handled_latest_pair = (
        ("handled_ts" in semantic_hint_text and "latest_ts" in semantic_hint_text)
        or ("last_handled_ts" in semantic_hint_text and "latest_ts" in semantic_hint_text)
        or ("consumer_handled_ts" in semantic_hint_text and "source_latest_ts" in semantic_hint_text)
        or ("handled_cursor" in semantic_hint_text and "source_cursor" in semantic_hint_text)
    )
    handled_ts = coerce_int_like(merged.get("handled_ts"))
    latest_ts = coerce_int_like(merged.get("latest_ts"))
    last_handled_ts = coerce_int_like(merged.get("last_handled_ts"))
    consumer_handled_ts = coerce_int_like(merged.get("consumer_handled_ts"))
    source_latest_ts = coerce_int_like(merged.get("source_latest_ts"))
    handled_cursor = first_nonempty_text(merged.get("handled_cursor"))
    source_cursor = first_nonempty_text(merged.get("source_cursor"))
    watermark_pair_satisfied = bool(
        (handled_ts is not None and latest_ts is not None and handled_ts >= latest_ts)
        or (last_handled_ts is not None and latest_ts is not None and last_handled_ts >= latest_ts)
        or (consumer_handled_ts is not None and source_latest_ts is not None and consumer_handled_ts >= source_latest_ts)
        or (handled_cursor and source_cursor and handled_cursor == source_cursor)
    )
    has_no_change_hint = any(token in semantic_hint_text for token in TARGET_COLLECTION_NO_CHANGE_HINT_TOKENS)
    return bool(text_has_handled_latest_pair or watermark_pair_satisfied or has_no_change_hint)


def infer_canonical_coverage_family_aliases(
    *,
    task: Any = "",
    session_path: Any = "",
    meta: Optional[Dict[str, Any]] = None,
    suggestion: Optional[Dict[str, Any]] = None,
    evidence: Any = None,
) -> Dict[str, Any]:
    merged: Dict[str, Any] = {}
    if isinstance(suggestion, dict):
        merged.update(suggestion)
    if isinstance(meta, dict):
        merged.update(meta)
    normalized_task = first_nonempty_text(
        task,
        merged.get("source_task"),
        merged.get("task"),
        merged.get("tasks"),
    )
    session_text = first_nonempty_text(
        session_path,
        merged.get("session_path"),
        merged.get("source_session_path"),
        merged.get("session_paths"),
    )
    lowered_session_text = session_text.lower()
    decision_basis = merged.get("decision_basis") if isinstance(merged.get("decision_basis"), dict) else {}
    comparison_context = (
        merged.get("comparison_context")
        if isinstance(merged.get("comparison_context"), dict)
        else {}
    )
    compared_values = merged.get("compared_values")
    if not isinstance(compared_values, dict):
        compared_values = merged.get("source_compared_values")
    if not isinstance(compared_values, dict):
        compared_values = {}
    wake_contract = merged.get("wake_contract") if isinstance(merged.get("wake_contract"), dict) else {}
    decision = str(
        merged.get("decision")
        or merged.get("source_decision")
        or decision_basis.get("decision")
        or ""
    ).strip().lower()
    reason_code = str(
        merged.get("reason_code")
        or merged.get("source_reason_code")
        or decision_basis.get("reason_code")
        or ""
    ).strip().lower()
    failure_class = str(
        merged.get("failure_class")
        or merged.get("source_failure_class")
        or ""
    ).strip().lower()
    snapshot_kind = str(
        merged.get("snapshot_kind")
        or merged.get("source_snapshot_kind")
        or ""
    ).strip().lower()
    wake_source = str(
        merged.get("wake_source")
        or merged.get("source_wake_source")
        or wake_contract.get("wake_source")
        or ""
    ).strip()
    lock_state = str(
        merged.get("lock_state")
        or merged.get("source_lock_state")
        or decision_basis.get("lock_state")
        or ""
    ).strip().lower()
    selected_evidence = evidence
    if selected_evidence is None:
        selected_evidence = merged.get("evidence")
    if selected_evidence is None:
        selected_evidence = merged.get("source_evidence")
    evidence_text = evidence_signal_text(selected_evidence)
    core_stage_runtime_hint_text = "\n".join(
        [
            str(value).strip()
            for value in (
                merged.get("headline"),
                merged.get("title"),
                merged.get("proposal"),
                merged.get("suggestion"),
                merged.get("rationale"),
                merged.get("why_now"),
                merged.get("why_it_improves_efficiency"),
                merged.get("message"),
            )
            if has_summary_value(value)
        ]
    ).lower()
    lowered_evidence_text = evidence_text.lower()
    stage_runtime_contract = (
        merged.get("stage_runtime_contract")
        if isinstance(merged.get("stage_runtime_contract"), dict)
        else {}
    )
    explicit_coverage_key, explicit_template_id = normalize_template_keys(
        first_nonempty_text(
            merged.get("coverage_key"),
            merged.get("source_coverage_key"),
            merged.get("binding_coverage_key"),
            merged.get("bound_coverage_key"),
            merged.get("primary_coverage_key"),
        ),
        first_nonempty_text(
            merged.get("template_id"),
            merged.get("source_template_id"),
            merged.get("binding_template_id"),
            merged.get("bound_template_id"),
            merged.get("primary_template_id"),
        ),
        mirror=False,
    )
    explicit_coverage_aliases = unique_text_list(
        [explicit_coverage_key]
        + [
            first_nonempty_text(
                merged.get("lineage_bridge_coverage_key"),
                merged.get("source_lineage_bridge_coverage_key"),
            )
        ]
        + (merged.get("coverage_families", []) if isinstance(merged.get("coverage_families"), list) else [])
        + (
            merged.get("lineage_bridge_coverage_families", [])
            if isinstance(merged.get("lineage_bridge_coverage_families"), list)
            else []
        )
        + (
            merged.get("bridge_coverage_families", [])
            if isinstance(merged.get("bridge_coverage_families"), list)
            else []
        )
        + (
            merged.get("capability_coverage_aliases", [])
            if isinstance(merged.get("capability_coverage_aliases"), list)
            else []
        )
        + (
            merged.get("legacy_coverage_aliases", [])
            if isinstance(merged.get("legacy_coverage_aliases"), list)
            else []
        )
        + (
            merged.get("resolution_coverage_aliases", [])
            if isinstance(merged.get("resolution_coverage_aliases"), list)
            else []
        )
        + (
            merged.get("lineage_bridge_resolution_coverage_aliases", [])
            if isinstance(merged.get("lineage_bridge_resolution_coverage_aliases"), list)
            else []
        )
        + (
            merged.get("bridge_resolution_coverage_aliases", [])
            if isinstance(merged.get("bridge_resolution_coverage_aliases"), list)
            else []
        )
        + (merged.get("resolution_coverage_keys", []) if isinstance(merged.get("resolution_coverage_keys"), list) else [])
        + (
            merged.get("lineage_bridge_resolution_coverage_keys", [])
            if isinstance(merged.get("lineage_bridge_resolution_coverage_keys"), list)
            else []
        )
        + (
            merged.get("binding_resolution_coverage_aliases", [])
            if isinstance(merged.get("binding_resolution_coverage_aliases"), list)
            else []
        )
        + (
            merged.get("binding_resolution_coverage_keys", [])
            if isinstance(merged.get("binding_resolution_coverage_keys"), list)
            else []
        )
        + (
            merged.get("bound_resolution_coverage_aliases", [])
            if isinstance(merged.get("bound_resolution_coverage_aliases"), list)
            else []
        )
        + (
            merged.get("bound_resolution_coverage_keys", [])
            if isinstance(merged.get("bound_resolution_coverage_keys"), list)
            else []
        )
        + (
            merged.get("primary_resolution_coverage_aliases", [])
            if isinstance(merged.get("primary_resolution_coverage_aliases"), list)
            else []
        )
        + (
            merged.get("primary_resolution_coverage_keys", [])
            if isinstance(merged.get("primary_resolution_coverage_keys"), list)
            else []
        )
    )
    explicit_template_aliases = unique_text_list(
        [explicit_template_id]
        + [
            first_nonempty_text(
                merged.get("lineage_bridge_template_id"),
                merged.get("source_lineage_bridge_template_id"),
            )
        ]
        + (merged.get("template_families", []) if isinstance(merged.get("template_families"), list) else [])
        + (
            merged.get("lineage_bridge_template_families", [])
            if isinstance(merged.get("lineage_bridge_template_families"), list)
            else []
        )
        + (
            merged.get("bridge_template_families", [])
            if isinstance(merged.get("bridge_template_families"), list)
            else []
        )
        + (
            merged.get("capability_template_aliases", [])
            if isinstance(merged.get("capability_template_aliases"), list)
            else []
        )
        + (
            merged.get("legacy_template_aliases", [])
            if isinstance(merged.get("legacy_template_aliases"), list)
            else []
        )
        + (
            merged.get("resolution_template_aliases", [])
            if isinstance(merged.get("resolution_template_aliases"), list)
            else []
        )
        + (
            merged.get("lineage_bridge_resolution_template_aliases", [])
            if isinstance(merged.get("lineage_bridge_resolution_template_aliases"), list)
            else []
        )
        + (
            merged.get("bridge_resolution_template_aliases", [])
            if isinstance(merged.get("bridge_resolution_template_aliases"), list)
            else []
        )
        + (merged.get("resolution_template_ids", []) if isinstance(merged.get("resolution_template_ids"), list) else [])
        + (
            merged.get("lineage_bridge_resolution_template_ids", [])
            if isinstance(merged.get("lineage_bridge_resolution_template_ids"), list)
            else []
        )
        + (
            merged.get("binding_resolution_template_aliases", [])
            if isinstance(merged.get("binding_resolution_template_aliases"), list)
            else []
        )
        + (
            merged.get("binding_resolution_template_ids", [])
            if isinstance(merged.get("binding_resolution_template_ids"), list)
            else []
        )
        + (
            merged.get("bound_resolution_template_aliases", [])
            if isinstance(merged.get("bound_resolution_template_aliases"), list)
            else []
        )
        + (
            merged.get("bound_resolution_template_ids", [])
            if isinstance(merged.get("bound_resolution_template_ids"), list)
            else []
        )
        + (
            merged.get("primary_resolution_template_aliases", [])
            if isinstance(merged.get("primary_resolution_template_aliases"), list)
            else []
        )
        + (
            merged.get("primary_resolution_template_ids", [])
            if isinstance(merged.get("primary_resolution_template_ids"), list)
            else []
        )
    )
    stage_runtime_known_fingerprint = str(merged.get("fingerprint", "")).strip() in STAGE_RUNTIME_DIAGNOSTIC_BRIDGE_FINGERPRINTS
    self_iterate_start_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in SELF_ITERATE_START_CONTRACT_BRIDGE_FINGERPRINTS
    )
    tick_run_advanced_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in TICK_RUN_ADVANCED_RECEIPT_BRIDGE_FINGERPRINTS
    )
    cancel_receipt_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in CANCEL_RECEIPT_BRIDGE_FINGERPRINTS
    )
    stage_receipt_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in STAGE_RECEIPT_BRIDGE_FINGERPRINTS
    )
    failure_receipt_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in FAILURE_RECEIPT_BRIDGE_FINGERPRINTS
    )
    self_iterate_stage_artifact_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_FINGERPRINTS
    )
    shared_verdict_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in SHARED_VERDICT_RECEIPT_BRIDGE_FINGERPRINTS
    )
    receipt_driven_single_flight_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_BRIDGE_FINGERPRINTS
    )
    structured_receipt_default_fact_source_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip()
        in STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_BRIDGE_FINGERPRINTS
    )
    reprove_structured_poc_handoff_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in REPROVE_STRUCTURED_POC_HANDOFF_BRIDGE_FINGERPRINTS
    )
    tick_wake_contract_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in TICK_WAKE_CONTRACT_BRIDGE_FINGERPRINTS
    )
    stage_runtime_explicit_alias = bool(
        explicit_coverage_key in STAGE_RUNTIME_DIAGNOSTIC_LEGACY_COVERAGE_ALIASES
        or explicit_template_id in STAGE_RUNTIME_DIAGNOSTIC_LEGACY_TEMPLATE_ALIASES
        or any(alias in STAGE_RUNTIME_DIAGNOSTIC_LEGACY_COVERAGE_ALIASES for alias in explicit_coverage_aliases)
        or any(alias in STAGE_RUNTIME_DIAGNOSTIC_LEGACY_TEMPLATE_ALIASES for alias in explicit_template_aliases)
    )
    tick_run_advanced_explicit_alias = bool(
        explicit_coverage_key in TICK_RUN_ADVANCED_RECEIPT_COVERAGE_FAMILIES
        or explicit_template_id in TICK_RUN_ADVANCED_RECEIPT_TEMPLATE_FAMILIES
        or any(alias in TICK_RUN_ADVANCED_RECEIPT_COVERAGE_FAMILIES for alias in explicit_coverage_aliases)
        or any(alias in TICK_RUN_ADVANCED_RECEIPT_TEMPLATE_FAMILIES for alias in explicit_template_aliases)
        or explicit_coverage_key in TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_ALIASES
        or explicit_template_id in TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_TEMPLATE_ALIASES
        or any(alias in TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_ALIASES for alias in explicit_coverage_aliases)
        or any(alias in TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_TEMPLATE_ALIASES for alias in explicit_template_aliases)
    )
    cancel_receipt_explicit_alias = bool(
        explicit_coverage_key in CANCEL_RECEIPT_COVERAGE_FAMILIES
        or explicit_template_id in CANCEL_RECEIPT_TEMPLATE_FAMILIES
        or any(alias in CANCEL_RECEIPT_COVERAGE_FAMILIES for alias in explicit_coverage_aliases)
        or any(alias in CANCEL_RECEIPT_TEMPLATE_FAMILIES for alias in explicit_template_aliases)
    )
    stage_receipt_explicit_alias = bool(
        explicit_coverage_key in STAGE_RECEIPT_COVERAGE_FAMILIES
        or explicit_template_id in STAGE_RECEIPT_TEMPLATE_FAMILIES
        or any(alias in STAGE_RECEIPT_COVERAGE_FAMILIES for alias in explicit_coverage_aliases)
        or any(alias in STAGE_RECEIPT_TEMPLATE_FAMILIES for alias in explicit_template_aliases)
    )
    entity_identity_explicit_alias = bool(
        explicit_coverage_key in ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES
        or explicit_template_id in ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES
        or any(alias in ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES for alias in explicit_coverage_aliases)
        or any(alias in ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES for alias in explicit_template_aliases)
    )
    failure_receipt_explicit_alias = bool(
        explicit_coverage_key in FAILURE_RECEIPT_RESOLUTION_COVERAGE_ALIASES
        or explicit_template_id in FAILURE_RECEIPT_RESOLUTION_TEMPLATE_ALIASES
        or any(alias in FAILURE_RECEIPT_RESOLUTION_COVERAGE_ALIASES for alias in explicit_coverage_aliases)
        or any(alias in FAILURE_RECEIPT_RESOLUTION_TEMPLATE_ALIASES for alias in explicit_template_aliases)
    )
    watchdog_lock_wait_explicit_alias = bool(
        explicit_coverage_key in WATCHDOG_LOCK_WAIT_CONTEXT_COVERAGE_FAMILIES
        or explicit_template_id in WATCHDOG_LOCK_WAIT_CONTEXT_TEMPLATE_FAMILIES
        or any(alias in WATCHDOG_LOCK_WAIT_CONTEXT_COVERAGE_FAMILIES for alias in explicit_coverage_aliases)
        or any(alias in WATCHDOG_LOCK_WAIT_CONTEXT_TEMPLATE_FAMILIES for alias in explicit_template_aliases)
    )
    watchdog_pipeline_repair_explicit_alias = bool(
        explicit_coverage_key in WATCHDOG_PIPELINE_REPAIR_RECEIPT_COVERAGE_FAMILIES
        or explicit_template_id in WATCHDOG_PIPELINE_REPAIR_RECEIPT_TEMPLATE_FAMILIES
        or any(alias in WATCHDOG_PIPELINE_REPAIR_RECEIPT_COVERAGE_FAMILIES for alias in explicit_coverage_aliases)
        or any(alias in WATCHDOG_PIPELINE_REPAIR_RECEIPT_TEMPLATE_FAMILIES for alias in explicit_template_aliases)
    )
    self_iterate_stage_artifact_explicit_alias = bool(
        explicit_coverage_key in SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES
        or explicit_template_id in SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_TEMPLATE_FAMILIES
        or any(alias in SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES for alias in explicit_coverage_aliases)
        or any(alias in SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_TEMPLATE_FAMILIES for alias in explicit_template_aliases)
    )
    shared_verdict_explicit_alias = bool(
        explicit_coverage_key in SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES
        or explicit_template_id in SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES
        or any(alias in SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES for alias in explicit_coverage_aliases)
        or any(alias in SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES for alias in explicit_template_aliases)
    )
    receipt_driven_single_flight_explicit_alias = bool(
        explicit_coverage_key == RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_COVERAGE_KEY
        or explicit_template_id == RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_TEMPLATE_ID
        or any(alias == RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_COVERAGE_KEY for alias in explicit_coverage_aliases)
        or any(alias == RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_TEMPLATE_ID for alias in explicit_template_aliases)
    )
    structured_receipt_default_fact_source_explicit_alias = bool(
        explicit_coverage_key == STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_COVERAGE_KEY
        or explicit_template_id == STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_TEMPLATE_ID
        or any(alias == STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_COVERAGE_KEY for alias in explicit_coverage_aliases)
        or any(alias == STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_TEMPLATE_ID for alias in explicit_template_aliases)
    )
    reprove_structured_poc_handoff_explicit_alias = bool(
        explicit_coverage_key in REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES
        or explicit_template_id in REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES
        or any(alias in REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES for alias in explicit_coverage_aliases)
        or any(alias in REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES for alias in explicit_template_aliases)
    )
    tick_wake_contract_explicit_alias = bool(
        explicit_coverage_key == "tick_wake_contract"
        or explicit_template_id == "fallback.tick_wake_contract"
        or any(alias == "tick_wake_contract" for alias in explicit_coverage_aliases)
        or any(alias == "fallback.tick_wake_contract" for alias in explicit_template_aliases)
    )

    def _has_stage_artifact_entries(value: Any) -> bool:
        if not isinstance(value, dict) or not value:
            return False
        for entry in value.values():
            if not isinstance(entry, dict):
                continue
            resolution = entry.get("resolution") if isinstance(entry.get("resolution"), dict) else entry
            if any(
                has_summary_value(resolution.get(key))
                for key in (
                    "canonical_key",
                    "legacy_alias",
                    "source_path",
                    "source_kind",
                    "fallback_origin",
                    "missing_reason",
                )
            ):
                return True
        return False

    self_iterate_stage_artifact_inline_signal = bool(
        any(
            _has_stage_artifact_entries(merged.get(key))
            for key in (
                "artifact_resolvers",
                "canonical_artifact_resolvers",
                "extra_artifact_resolvers",
                "extra_canonical_artifact_resolvers",
            )
        )
        and any(
            _has_stage_artifact_entries(merged.get(key))
            for key in (
                "artifact_sources",
                "canonical_artifact_sources",
                "extra_artifact_sources",
                "extra_canonical_artifact_sources",
            )
        )
    )
    self_iterate_stage_artifact_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_HINT_TOKENS)
        or (
            "artifact" in core_stage_runtime_hint_text
            and "canonical key" in core_stage_runtime_hint_text
            and "结构化输出" in core_stage_runtime_hint_text
        )
    )
    self_iterate_stage_artifact_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_HINT_TOKENS)
        or any(
            token in lowered_evidence_text
            for token in (
                "self_iterate_plan",
                "self_iterate_execute",
                "self_iterate_verify",
                "self_iterate_report",
            )
        )
    )
    collect_task = bool(
        normalized_task in {"self_iterate_collect", "vuln_pipeline_self_iterate_collect"}
        or "self_iterate_collect" in lowered_session_text
    )
    collect_summary = normalize_finish_collect_summary(merged)
    collect_summary_counts = collect_summary.get("counts") if isinstance(collect_summary.get("counts"), dict) else {}
    collect_summary_candidate: Dict[str, Any] = dict(collect_summary)
    for key in (
        "generated_at",
        "board_path",
        "payload_path",
        "board_generated_at",
        "review_input_source",
        "watermark_source",
        "board_watermark",
        "input_watermark",
        "previous_generated_at",
        "previous_board_generated_at",
        "previous_payload_path",
        "previous_board_path",
        "previous_input_watermark",
        "previous_board_watermark",
        "input_baseline",
        "group_count",
        "covered_group_count",
        "open_group_count",
        "actionable_group_count",
        "low_signal_group_count",
        "counts",
    ):
        if key not in collect_summary_candidate and has_summary_value(merged.get(key)):
            collect_summary_candidate[key] = merged.get(key)
    if isinstance(collect_summary_candidate.get("counts"), dict):
        collect_summary_counts = collect_summary_candidate.get("counts") or {}
    collect_summary_known_fingerprint = (
        str(merged.get("fingerprint", "")).strip() in SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_BRIDGE_FINGERPRINTS
    )
    collect_summary_explicit_alias = bool(
        explicit_coverage_key == "self_iterate_collect_incremental_summary"
        or explicit_template_id == "fallback.self_iterate_collect_incremental_summary"
        or any(alias == "self_iterate_collect_incremental_summary" for alias in explicit_coverage_aliases)
        or any(alias == "fallback.self_iterate_collect_incremental_summary" for alias in explicit_template_aliases)
    )
    collect_summary_core_fields_present = all(
        has_summary_value(collect_summary_candidate.get(key))
        for key in ("board_path", "payload_path", "board_generated_at", "review_input_source")
    )
    collect_summary_watermark_present = any(
        has_summary_value(collect_summary_candidate.get(key))
        for key in (
            "board_watermark",
            "input_watermark",
            "previous_board_path",
            "previous_generated_at",
            "previous_board_generated_at",
            "previous_input_watermark",
            "previous_board_watermark",
        )
    )
    collect_summary_count_fields_present = all(
        key in collect_summary_candidate
        or key in collect_summary_counts
        or alias in collect_summary_counts
        for key, alias in (
            ("open_group_count", "open"),
            ("covered_group_count", "covered"),
            ("actionable_group_count", "actionable"),
            ("low_signal_group_count", "low_signal"),
        )
    )
    collect_summary_inline_signal = bool(
        snapshot_kind == "self_iterate_collect"
        and collect_summary_core_fields_present
        and collect_summary_watermark_present
        and collect_summary_count_fields_present
    )
    stage_runtime_inline_signal = bool(
        stage_runtime_contract
        or any(
            has_summary_value(merged.get(key))
            for key in (
                "attempt_id",
                "lease_id",
                "heartbeat_at",
                "progress_seq",
                "lease_status",
                "completion_token",
                "previous_completion_token",
            )
        )
    )
    cancel_receipt = normalize_cancel_receipt(
        merged.get("cancel_receipt") if isinstance(merged.get("cancel_receipt"), dict) else None,
        merged,
    )
    cancel_receipt_inline_signal = bool(cancel_receipt)
    cancel_receipt_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in CANCEL_RECEIPT_HINT_TOKENS)
        or ("cancel" in core_stage_runtime_hint_text and "snapshot" in core_stage_runtime_hint_text)
    )
    cancel_receipt_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in CANCEL_RECEIPT_HINT_TOKENS)
        or ("cancel_receipt_path" in lowered_evidence_text and "cancel_terminal_snapshot_path" in lowered_evidence_text)
    )
    stage_receipt = normalize_stage_receipt(
        merged.get("stage_receipt") if isinstance(merged.get("stage_receipt"), dict) else None,
        merged,
    )
    stage_receipt_inline_signal = bool(stage_receipt)
    entity_identity_contract = normalize_entity_identity_contract(stage_receipt or merged, stage_receipt or merged)
    entity_identity_inline_signal = bool(entity_identity_contract)
    stage_receipt_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in STAGE_RECEIPT_HINT_TOKENS)
        or (
            "receipt" in core_stage_runtime_hint_text
            and "stage" in core_stage_runtime_hint_text
            and "handoff" in core_stage_runtime_hint_text
        )
    )
    stage_receipt_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in STAGE_RECEIPT_HINT_TOKENS)
        or (
            "stage_receipt_path" in lowered_evidence_text
            and "source_kind" in lowered_evidence_text
            and "stage_receipt" in lowered_evidence_text
        )
    )
    failure_receipt = normalize_failure_receipt(
        merged.get("failure_receipt") if isinstance(merged.get("failure_receipt"), dict) else None,
        merged,
    )
    failure_receipt_inline_signal = bool(failure_receipt)
    failure_receipt_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in FAILURE_RECEIPT_HINT_TOKENS)
        or (
            "watchdog" in core_stage_runtime_hint_text
            and "failure contract" in core_stage_runtime_hint_text
        )
    )
    failure_receipt_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in FAILURE_RECEIPT_HINT_TOKENS)
        or (
            "failure_receipt_path" in lowered_evidence_text
            and "watchdog_failure_receipt_contract" in lowered_evidence_text
        )
    )
    watchdog_pipeline_repair_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in WATCHDOG_PIPELINE_REPAIR_RECEIPT_HINT_TOKENS)
    )
    watchdog_pipeline_repair_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in WATCHDOG_PIPELINE_REPAIR_RECEIPT_HINT_TOKENS)
    )
    has_watchdog_pipeline_repair_signal = bool(
        watchdog_pipeline_repair_explicit_alias
        or isinstance(merged.get("pipeline_repair_receipt"), dict)
        or (
            (
                normalized_task in {"task_watchdog", "watchdog"}
                or "task_watchdog" in lowered_session_text
                or "/task_watchdog/" in lowered_session_text
            )
            and (
                watchdog_pipeline_repair_hint_in_core
                or watchdog_pipeline_repair_hint_in_evidence
            )
        )
    )
    stage_runtime_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in STAGE_RUNTIME_COVERAGE_HINT_TOKENS)
        or ("lease_status" in core_stage_runtime_hint_text and "completion_token" in core_stage_runtime_hint_text)
    )
    stage_runtime_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in STAGE_RUNTIME_COVERAGE_HINT_TOKENS)
        or ("lease_status" in lowered_evidence_text and "completion_token" in lowered_evidence_text)
    )
    self_iterate_start_contract = normalize_self_iterate_start_contract(
        merged.get("self_iterate_start_contract")
        if isinstance(merged.get("self_iterate_start_contract"), dict)
        else merged
    )
    self_iterate_start_lineage_bridge = normalize_self_iterate_start_lineage_bridge(
        merged.get("self_iterate_start_lineage_bridge")
        if isinstance(merged.get("self_iterate_start_lineage_bridge"), dict)
        else ({**merged, "self_iterate_start_contract": self_iterate_start_contract} if self_iterate_start_contract else {})
    )
    self_iterate_start_lineage_bridge_coverage_key = first_nonempty_text(
        self_iterate_start_lineage_bridge.get("coverage_key"),
        self_iterate_start_lineage_bridge.get("lineage_bridge_coverage_key"),
    )
    self_iterate_start_lineage_bridge_template_id = first_nonempty_text(
        self_iterate_start_lineage_bridge.get("template_id"),
        self_iterate_start_lineage_bridge.get("lineage_bridge_template_id"),
    )
    explicit_coverage_aliases = unique_text_list(
        explicit_coverage_aliases
        + [self_iterate_start_lineage_bridge_coverage_key]
    )
    explicit_template_aliases = unique_text_list(
        explicit_template_aliases
        + [self_iterate_start_lineage_bridge_template_id]
    )
    self_iterate_start_explicit_alias = bool(
        explicit_coverage_key == "self_iterate_start_contract"
        or explicit_template_id == "fallback.self_iterate_start_contract"
        or any(alias == "self_iterate_start_contract" for alias in explicit_coverage_aliases)
        or any(alias == "fallback.self_iterate_start_contract" for alias in explicit_template_aliases)
        or any(alias in SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES for alias in explicit_coverage_aliases)
        or any(alias in SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES for alias in explicit_template_aliases)
        or self_iterate_start_lineage_bridge_coverage_key in SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES
        or self_iterate_start_lineage_bridge_template_id in SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES
        or str(self_iterate_start_contract.get("lineage_bridge_coverage_key", "")).strip()
        in SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES
        or str(self_iterate_start_contract.get("lineage_bridge_template_id", "")).strip()
        in SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES
    )
    self_iterate_start_inline_signal = bool(
        self_iterate_start_contract
        or self_iterate_start_lineage_bridge
        or all(
            has_summary_value(value)
            for value in (
                first_nonempty_text(merged.get("created_run_id"), merged.get("source_created_run_id")),
                first_nonempty_text(merged.get("source_repo"), merged.get("repo")),
                first_nonempty_text(merged.get("start_stage"), merged.get("source_start_stage")),
            )
        )
    ) and bool(
        any(
            token in core_stage_runtime_hint_text
            for token in SELF_ITERATE_START_CONTRACT_HINT_TOKENS
        )
        or any(
            has_summary_value(value)
            for value in (
                first_nonempty_text(merged.get("entrypoint_mode"), merged.get("source_entrypoint_mode")),
                first_nonempty_text(merged.get("expected_next_stage"), merged.get("source_expected_next_stage")),
                first_nonempty_text(merged.get("trigger_reason"), merged.get("source_trigger_reason")),
                first_nonempty_text(merged.get("resume_token"), merged.get("source_resume_token"), merged.get("handoff_token")),
                first_nonempty_text(merged.get("compatibility_mode"), merged.get("source_compatibility_mode")),
                first_nonempty_text(merged.get("handoff_token"), merged.get("source_resume_token")),
                first_nonempty_text(merged.get("lineage_mode"), merged.get("source_lineage_mode")),
                first_nonempty_text(merged.get("parent_run_id"), merged.get("source_parent_run_id")),
            )
        )
    )
    tick_task = (
        normalized_task in {"vuln_pipeline_tick", "tick"}
        or "vuln_pipeline_tick" in lowered_session_text
        or "/tick/" in lowered_session_text
    )
    watchdog_task = (
        normalized_task in {"task_watchdog", "watchdog"}
        or "task_watchdog" in lowered_session_text
        or "/task_watchdog/" in lowered_session_text
    )
    status_task = (
        normalized_task in {"vuln_pipeline_status", "status"}
        or snapshot_kind == "status_view"
        or "vuln_pipeline_status" in lowered_session_text
        or "状态视图" in evidence_text
        or "status view" in evidence_text
    )
    self_iterate_start_task = (
        normalized_task in {"vuln_pipeline_self_iterate_start", "self_iterate_start"}
        or snapshot_kind == "self_iterate_start"
        or "vuln_pipeline_self_iterate_start" in lowered_session_text
        or "/vuln_pipeline_self_iterate_start/" in lowered_session_text
    )
    tick_run_advanced_inline_signal = bool(
        tick_task
        and (
            reason_code == "run_advanced"
            or all(
                has_summary_value(value)
                for value in (
                    first_nonempty_text(merged.get("selected_run_id"), merged.get("source_selected_run_id")),
                    first_nonempty_text(merged.get("selected_stage_from"), merged.get("source_selected_stage_from")),
                    first_nonempty_text(merged.get("selected_stage_to"), merged.get("source_selected_stage_to")),
                )
            )
        )
        and any(
            has_summary_value(value)
            for value in (
                merged.get("candidate_run_count"),
                merged.get("runnable_count"),
                merged.get("elapsed_ms"),
                merged.get("unselected_reason_counts"),
            )
        )
    )
    self_iterate_start_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in SELF_ITERATE_START_CONTRACT_HINT_TOKENS)
        or ("created_run_id" in core_stage_runtime_hint_text and "start_stage" in core_stage_runtime_hint_text)
    )
    self_iterate_start_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in SELF_ITERATE_START_CONTRACT_HINT_TOKENS)
        or ("created_run_id" in lowered_evidence_text and "start_stage" in lowered_evidence_text)
    )
    tick_run_advanced_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in TICK_RUN_ADVANCED_HINT_TOKENS)
        or (
            "selected_run_id" in core_stage_runtime_hint_text
            and ("from_stage" in core_stage_runtime_hint_text or "to_stage" in core_stage_runtime_hint_text)
        )
    )
    tick_run_advanced_hint_in_evidence = bool(
        "tick 已推进一个 run" in lowered_evidence_text
        or "run_advanced" in lowered_evidence_text
        or "selected_run_id=" in lowered_evidence_text
    )
    tick_wake_contract_inline_signal = bool(
        wake_source
        or wake_contract
        or has_summary_value(merged.get("resume_token"))
        or has_summary_value(merged.get("next_expected_event_ts"))
        or merged.get("recommended_sleep_ms") is not None
    )
    tick_wake_contract_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in TICK_WAKE_CONTRACT_HINT_TOKENS)
    )
    tick_wake_contract_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in TICK_WAKE_CONTRACT_HINT_TOKENS)
    )
    collect_summary_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_HINT_TOKENS)
    )
    collect_summary_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in SELF_ITERATE_COLLECT_INCREMENTAL_SUMMARY_HINT_TOKENS)
    )
    shared_verdict_inline_signal = bool(has_shared_verdict_receipt(merged))
    reprove_structured_poc_handoff_inline_signal = bool(normalize_reprove_structured_poc_handoff(None, merged))
    shared_verdict_strong_hint_in_core = any(
        token in core_stage_runtime_hint_text for token in SHARED_VERDICT_STRONG_HINT_TOKENS
    )
    shared_verdict_supporting_hint_in_core = any(
        token in core_stage_runtime_hint_text for token in SHARED_VERDICT_SUPPORTING_HINT_TOKENS
    )
    shared_verdict_hint_in_core = bool(
        shared_verdict_strong_hint_in_core
        and shared_verdict_supporting_hint_in_core
    )
    shared_verdict_strong_hint_in_evidence = any(
        token in lowered_evidence_text for token in SHARED_VERDICT_STRONG_HINT_TOKENS
    )
    shared_verdict_supporting_hint_in_evidence = any(
        token in lowered_evidence_text for token in SHARED_VERDICT_SUPPORTING_HINT_TOKENS
    )
    shared_verdict_hint_in_evidence = bool(
        shared_verdict_strong_hint_in_evidence
        and shared_verdict_supporting_hint_in_evidence
    )
    receipt_driven_single_flight_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_HINT_TOKENS)
        or (
            "receipt" in core_stage_runtime_hint_text
            and "single-flight" in core_stage_runtime_hint_text
            and "handoff" in core_stage_runtime_hint_text
        )
    )
    receipt_driven_single_flight_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_HINT_TOKENS)
        or (
            "receipt" in lowered_evidence_text
            and "single-flight" in lowered_evidence_text
            and "handoff" in lowered_evidence_text
        )
    )
    structured_receipt_default_fact_source_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_HINT_TOKENS)
        or ("结构化回执" in core_stage_runtime_hint_text and "默认事实源" in core_stage_runtime_hint_text)
        or ("baseline receipt" in core_stage_runtime_hint_text and "default fact source" in core_stage_runtime_hint_text)
    )
    structured_receipt_default_fact_source_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_HINT_TOKENS)
        or ("结构化回执" in lowered_evidence_text and "默认事实源" in lowered_evidence_text)
        or ("baseline receipt" in lowered_evidence_text and "default fact source" in lowered_evidence_text)
    )
    reprove_structured_poc_handoff_hint_in_core = bool(
        any(token in core_stage_runtime_hint_text for token in REPROVE_STRUCTURED_POC_HANDOFF_HINT_TOKENS)
        or (
            "reprove" in core_stage_runtime_hint_text
            and "poc" in core_stage_runtime_hint_text
            and "handoff" in core_stage_runtime_hint_text
        )
    )
    reprove_structured_poc_handoff_hint_in_evidence = bool(
        any(token in lowered_evidence_text for token in REPROVE_STRUCTURED_POC_HANDOFF_HINT_TOKENS)
        or (
            "reprove_summary_path" in lowered_evidence_text
            and "parse_failure_reason_code" in lowered_evidence_text
        )
    )
    target_collection_no_change_bridge = infer_target_collection_no_change_bridge(
        normalized_task=normalized_task,
        lowered_session_text=lowered_session_text,
        merged=merged,
        evidence_text=evidence_text,
    )
    has_structured_decision_signal = bool(
        decision in STRUCTURED_DECISION_VALUES
        or target_collection_no_change_bridge
        or all(
            has_summary_value(
                merged.get(key)
                if key in merged
                else decision_basis.get(key)
            )
            for key in (
                "reason_code",
                "trigger_source",
                "handoff_token",
                "source_cursor",
                "handled_cursor",
                "next_poll_hint",
                "blocking_key",
            )
        )
    )
    has_comparison_signal = bool(
        comparison_context
        or compared_values
        or target_collection_no_change_bridge
        or any(
            has_summary_value(merged.get(key))
            for key in (
                "source_latest_ts",
                "consumer_handled_ts",
                "delta_ms",
                "downstream_action",
            )
        )
    )
    tick_task = (
        normalized_task in {"vuln_pipeline_tick", "tick"}
        or "vuln_pipeline_tick" in lowered_session_text
        or "/tick/" in lowered_session_text
    )
    status_task = (
        normalized_task in {"vuln_pipeline_status", "status"}
        or snapshot_kind == "status_view"
        or "vuln_pipeline_status" in lowered_session_text
        or "状态视图" in evidence_text
        or "status view" in evidence_text
    )
    self_iterate_start_task = (
        normalized_task in {"vuln_pipeline_self_iterate_start", "self_iterate_start"}
        or snapshot_kind == "self_iterate_start"
        or "vuln_pipeline_self_iterate_start" in lowered_session_text
        or "/vuln_pipeline_self_iterate_start/" in lowered_session_text
    )
    has_stage_runtime_signal = bool(
        stage_runtime_known_fingerprint
        or stage_runtime_explicit_alias
        or stage_runtime_hint_in_core
        or (
            stage_runtime_hint_in_evidence
            and (stage_runtime_inline_signal or not status_task)
        )
    )
    has_self_iterate_start_signal = bool(
        self_iterate_start_known_fingerprint
        or self_iterate_start_explicit_alias
        or (
            self_iterate_start_task
            and (
                self_iterate_start_inline_signal
                or self_iterate_start_hint_in_core
                or self_iterate_start_hint_in_evidence
            )
        )
    )
    has_tick_run_advanced_signal = bool(
        tick_run_advanced_known_fingerprint
        or tick_run_advanced_explicit_alias
        or tick_run_advanced_inline_signal
        or (tick_task and tick_run_advanced_hint_in_core and tick_run_advanced_hint_in_evidence)
    )
    has_cancel_receipt_signal = bool(
        cancel_receipt_known_fingerprint
        or cancel_receipt_explicit_alias
        or cancel_receipt_inline_signal
        or (cancel_receipt_hint_in_core and cancel_receipt_hint_in_evidence)
    )
    has_stage_receipt_signal = bool(
        stage_receipt_known_fingerprint
        or stage_receipt_explicit_alias
        or stage_receipt_inline_signal
        or stage_receipt_hint_in_core
        or (stage_receipt_hint_in_core and stage_receipt_hint_in_evidence)
    )
    has_entity_identity_signal = bool(
        entity_identity_explicit_alias
        or entity_identity_inline_signal
        or (
            has_stage_receipt_signal
            and any(
                has_summary_value(stage_receipt.get(key))
                for key in ("entity_id", "entity_kind", "external_ids", "upstream_receipt_path")
            )
        )
    )
    has_failure_receipt_signal = bool(
        failure_receipt_known_fingerprint
        or failure_receipt_explicit_alias
        or failure_receipt_inline_signal
        or failure_receipt_hint_in_core
        or (failure_receipt_hint_in_core and failure_receipt_hint_in_evidence)
    )
    has_collect_summary_signal = bool(
        collect_summary_known_fingerprint
        or collect_summary_explicit_alias
        or collect_summary_inline_signal
        or (
            collect_task
            and collect_summary_core_fields_present
            and collect_summary_count_fields_present
            and (collect_summary_watermark_present or (collect_summary_hint_in_core and collect_summary_hint_in_evidence))
        )
    )
    has_shared_verdict_signal = bool(
        shared_verdict_inline_signal
        or shared_verdict_known_fingerprint
        or shared_verdict_explicit_alias
        or (shared_verdict_hint_in_core and shared_verdict_hint_in_evidence)
    )
    has_receipt_driven_single_flight_signal = bool(
        receipt_driven_single_flight_known_fingerprint
        or receipt_driven_single_flight_explicit_alias
        or (receipt_driven_single_flight_hint_in_core and receipt_driven_single_flight_hint_in_evidence)
    )
    has_structured_receipt_default_fact_source_signal = bool(
        structured_receipt_default_fact_source_known_fingerprint
        or structured_receipt_default_fact_source_explicit_alias
        or (
            structured_receipt_default_fact_source_hint_in_core
            and structured_receipt_default_fact_source_hint_in_evidence
        )
    )
    has_reprove_structured_poc_handoff_signal = bool(
        reprove_structured_poc_handoff_inline_signal
        or reprove_structured_poc_handoff_known_fingerprint
        or reprove_structured_poc_handoff_explicit_alias
        or (reprove_structured_poc_handoff_hint_in_core and reprove_structured_poc_handoff_hint_in_evidence)
    )
    has_tick_wake_contract_signal = bool(
        tick_wake_contract_known_fingerprint
        or tick_wake_contract_explicit_alias
        or (
            (tick_task or watchdog_task)
            and (
                tick_wake_contract_inline_signal
                or tick_wake_contract_hint_in_core
                or tick_wake_contract_hint_in_evidence
            )
        )
    )
    shared_verdict_bridge_from_stage_artifact = bool(
        self_iterate_stage_artifact_known_fingerprint
        or self_iterate_stage_artifact_explicit_alias
    )
    has_self_iterate_stage_artifact_signal = bool(
        self_iterate_stage_artifact_known_fingerprint
        or self_iterate_stage_artifact_explicit_alias
        or self_iterate_stage_artifact_inline_signal
        or (self_iterate_stage_artifact_hint_in_core and self_iterate_stage_artifact_hint_in_evidence)
    )
    prefer_self_iterate_stage_artifact_primary = bool(
        has_self_iterate_stage_artifact_signal
        and (
            self_iterate_stage_artifact_known_fingerprint
            or self_iterate_stage_artifact_explicit_alias
            or (self_iterate_stage_artifact_hint_in_core and self_iterate_stage_artifact_hint_in_evidence)
        )
    )
    families: List[str] = []

    def _add_family(coverage_key: str) -> None:
        if coverage_key and coverage_key not in families:
            families.append(coverage_key)

    if has_receipt_driven_single_flight_signal:
        _add_family(RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_COVERAGE_KEY)
    if has_structured_receipt_default_fact_source_signal:
        _add_family(STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_COVERAGE_KEY)
    if has_tick_run_advanced_signal:
        _add_family("tick_run_advanced_receipt")
    if has_tick_run_advanced_signal:
        for alias in TICK_RUN_ADVANCED_RECEIPT_COVERAGE_FAMILIES[1:]:
            _add_family(alias)
    if has_cancel_receipt_signal:
        _add_family(CANCEL_RECEIPT_COVERAGE_FAMILIES[0])
        for alias in CANCEL_RECEIPT_COVERAGE_FAMILIES[1:]:
            _add_family(alias)
    if has_collect_summary_signal:
        _add_family("self_iterate_collect_incremental_summary")
    if has_reprove_structured_poc_handoff_signal:
        _add_family(REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES[0])
    if has_stage_receipt_signal:
        _add_family(STAGE_RECEIPT_COVERAGE_FAMILIES[0])
    if has_entity_identity_signal:
        for alias in ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES:
            _add_family(alias)
    if has_watchdog_pipeline_repair_signal:
        _add_family(WATCHDOG_PIPELINE_REPAIR_RECEIPT_COVERAGE_FAMILIES[0])
        for alias in WATCHDOG_PIPELINE_REPAIR_RECEIPT_COVERAGE_FAMILIES[1:]:
            _add_family(alias)
    if has_failure_receipt_signal:
        _add_family(FAILURE_RECEIPT_COVERAGE_FAMILIES[0])
    if prefer_self_iterate_stage_artifact_primary:
        _add_family(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES[0])
        for alias in SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_BRIDGE_COVERAGE_ALIASES:
            _add_family(alias)
    if has_shared_verdict_signal or shared_verdict_bridge_from_stage_artifact:
        _add_family(SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[0])
        for alias in SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[1:]:
            _add_family(alias)
    if has_self_iterate_stage_artifact_signal and not prefer_self_iterate_stage_artifact_primary:
        _add_family(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES[0])
        for alias in SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_BRIDGE_COVERAGE_ALIASES:
            _add_family(alias)
    if has_self_iterate_start_signal:
        _add_family("self_iterate_start_contract")
    if self_iterate_start_lineage_bridge_coverage_key in SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES:
        _add_family(self_iterate_start_lineage_bridge_coverage_key)
    if has_stage_runtime_signal:
        _add_family("stage_runtime_diagnostic_contract")
    if status_task:
        _add_family("status_dual_track_snapshot")
    if tick_task and (
        reason_code.startswith("tick_lock_")
        or lock_state
        or "tick 锁被占用" in evidence_text
        or "tick lock" in evidence_text
    ):
        _add_family("tick_lock_wait_context")
    if watchdog_lock_wait_explicit_alias or watchdog_task and (
        reason_code.startswith("watchdog_lock_")
        or isinstance(merged.get("watchdog_lock_wait_receipt"), dict)
        or "watchdog 锁被占用" in evidence_text
        or "watchdog lock" in evidence_text
    ):
        _add_family(WATCHDOG_LOCK_WAIT_CONTEXT_COVERAGE_FAMILIES[0])
        for alias in WATCHDOG_LOCK_WAIT_CONTEXT_COVERAGE_FAMILIES[1:]:
            _add_family(alias)
    if tick_task and (
        reason_code in {"queue_empty", "waiting_approval", "backoff", "blocked", "mixed_blockers"}
        or "tick 快速判空" in evidence_text
        or "tick 本轮没有可推进的 run" in evidence_text
    ):
        _add_family("tick_idle_summary")
    if (
        reason_code == DEPENDENCY_CAPACITY_REASON_CODE
        or failure_class == DEPENDENCY_CAPACITY_FAILURE_CLASS
        or str(merged.get("failure_family", "")).strip() == DEPENDENCY_CAPACITY_FAILURE_CLASS
    ):
        _add_family(DEPENDENCY_CAPACITY_COVERAGE_KEY)
    if has_tick_wake_contract_signal:
        _add_family("tick_wake_contract")
    if has_comparison_signal:
        _add_family("compare_context_contract")
    if has_structured_decision_signal:
        _add_family("structured_decision_receipt")
    template_families = unique_text_list([fallback_template_id(key) for key in families])
    capability_coverage_aliases: List[str] = []
    capability_template_aliases: List[str] = []
    if has_tick_run_advanced_signal:
        capability_coverage_aliases = unique_text_list(
            capability_coverage_aliases + list(TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_ALIASES)
        )
        capability_template_aliases = unique_text_list(
            capability_template_aliases + list(TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_TEMPLATE_ALIASES)
        )
    if has_receipt_driven_single_flight_signal or has_structured_receipt_default_fact_source_signal:
        capability_coverage_aliases = unique_text_list(
            capability_coverage_aliases + list(RECEIPT_PRIMARY_BINDING_CAPABILITY_COVERAGE_ALIASES)
        )
        capability_template_aliases = unique_text_list(
            capability_template_aliases + list(RECEIPT_PRIMARY_BINDING_CAPABILITY_TEMPLATE_ALIASES)
        )
    resolution_coverage_aliases = [families[0]] if families else []
    resolution_template_aliases = [template_families[0]] if template_families else []
    if has_self_iterate_start_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases + list(SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases + list(SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES)
        )
    if has_tick_run_advanced_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(TICK_RUN_ADVANCED_RECEIPT_RESOLUTION_COVERAGE_ALIASES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(TICK_RUN_ADVANCED_RECEIPT_RESOLUTION_TEMPLATE_ALIASES)
        )
    if has_cancel_receipt_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(CANCEL_RECEIPT_COVERAGE_FAMILIES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(CANCEL_RECEIPT_TEMPLATE_FAMILIES)
        )
    if has_reprove_structured_poc_handoff_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES)
        )
    if has_stage_receipt_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(STAGE_RECEIPT_COVERAGE_FAMILIES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(STAGE_RECEIPT_TEMPLATE_FAMILIES)
        )
    if has_entity_identity_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES)
        )
    if has_watchdog_pipeline_repair_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(WATCHDOG_PIPELINE_REPAIR_RECEIPT_RESOLUTION_COVERAGE_ALIASES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(WATCHDOG_PIPELINE_REPAIR_RECEIPT_RESOLUTION_TEMPLATE_ALIASES)
        )
    if has_failure_receipt_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(FAILURE_RECEIPT_RESOLUTION_COVERAGE_ALIASES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(FAILURE_RECEIPT_RESOLUTION_TEMPLATE_ALIASES)
        )
    if has_self_iterate_stage_artifact_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_COVERAGE_FAMILIES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_TEMPLATE_FAMILIES)
        )
    if has_shared_verdict_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES)
        )
    if has_receipt_driven_single_flight_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_RESOLUTION_COVERAGE_ALIASES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(RECEIPT_DRIVEN_SINGLE_FLIGHT_HANDOFF_RESOLUTION_TEMPLATE_ALIASES)
        )
    if has_structured_receipt_default_fact_source_signal:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_RESOLUTION_COVERAGE_ALIASES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(STRUCTURED_RECEIPT_DEFAULT_FACT_SOURCE_RESOLUTION_TEMPLATE_ALIASES)
        )
    tick_lock_wait_primary = bool(
        tick_task
        and (
            reason_code.startswith("tick_lock_")
            or lock_state
            or "tick 锁被占用" in evidence_text
            or "tick lock" in evidence_text
        )
    )
    if has_tick_wake_contract_signal and not tick_lock_wait_primary:
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases + ["tick_wake_contract"]
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases + ["fallback.tick_wake_contract"]
        )
    if watchdog_lock_wait_explicit_alias or isinstance(merged.get("watchdog_lock_wait_receipt"), dict):
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases
            + list(WATCHDOG_LOCK_WAIT_CONTEXT_RESOLUTION_COVERAGE_ALIASES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases
            + list(WATCHDOG_LOCK_WAIT_CONTEXT_RESOLUTION_TEMPLATE_ALIASES)
        )
    if target_collection_no_change_bridge:
        bridge_coverage_aliases = unique_text_list(
            [key for key in families if key in {"compare_context_contract", "structured_decision_receipt"}]
        )
        bridge_template_aliases = unique_text_list([fallback_template_id(key) for key in bridge_coverage_aliases])
        if bridge_coverage_aliases:
            resolution_coverage_aliases = bridge_coverage_aliases
        if bridge_template_aliases:
            resolution_template_aliases = bridge_template_aliases
    return {
        "coverage_key": families[0] if families else "",
        "template_id": template_families[0] if template_families else "",
        "coverage_families": families,
        "template_families": template_families,
        "capability_coverage_aliases": capability_coverage_aliases,
        "capability_template_aliases": capability_template_aliases,
        "resolution_coverage_aliases": resolution_coverage_aliases,
        "resolution_template_aliases": resolution_template_aliases,
        "target_collection_no_change_bridge": target_collection_no_change_bridge,
    }


def normalize_suggestion_record_coverage(record: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(record, dict):
        return {
            "coverage_key": "",
            "template_id": "",
            "coverage_families": [],
            "template_families": [],
            "capability_coverage_aliases": [],
            "capability_template_aliases": [],
            "resolution_coverage_keys": [],
            "resolution_template_ids": [],
        }
    supplied_coverage_key, supplied_template_id = normalize_template_keys(
        record.get("coverage_key"),
        record.get("template_id"),
        mirror=True,
    )
    bound_primary_coverage_key, bound_primary_template_id = normalize_template_keys(
        first_nonempty_text(
            record.get("binding_coverage_key"),
            record.get("bound_coverage_key"),
            record.get("primary_coverage_key"),
        ),
        first_nonempty_text(
            record.get("binding_template_id"),
            record.get("bound_template_id"),
            record.get("primary_template_id"),
        ),
        mirror=False,
    )
    canonical_families = infer_canonical_coverage_family_aliases(
        task=record.get("source_task") or record.get("task") or "",
        session_path=record.get("session_path") or "",
        meta=record,
        suggestion=record,
        evidence=record.get("evidence"),
    )
    coverage_key = bound_primary_coverage_key or str(canonical_families.get("coverage_key", "")).strip() or supplied_coverage_key
    template_id = bound_primary_template_id or str(canonical_families.get("template_id", "")).strip() or supplied_template_id
    if not template_id and coverage_key:
        template_id = fallback_template_id(coverage_key)
    coverage_families = unique_text_list(
        list(canonical_families.get("coverage_families", []))
        + [coverage_key, supplied_coverage_key, bound_primary_coverage_key]
        + (record.get("coverage_families", []) if isinstance(record.get("coverage_families"), list) else [])
        + (record.get("binding_resolution_coverage_aliases", []) if isinstance(record.get("binding_resolution_coverage_aliases"), list) else [])
        + (record.get("binding_resolution_coverage_keys", []) if isinstance(record.get("binding_resolution_coverage_keys"), list) else [])
    )
    template_families = unique_text_list(
        list(canonical_families.get("template_families", []))
        + [template_id, supplied_template_id, bound_primary_template_id]
        + (record.get("template_families", []) if isinstance(record.get("template_families"), list) else [])
        + (record.get("binding_resolution_template_aliases", []) if isinstance(record.get("binding_resolution_template_aliases"), list) else [])
        + (record.get("binding_resolution_template_ids", []) if isinstance(record.get("binding_resolution_template_ids"), list) else [])
        + ([fallback_template_id(coverage_key)] if coverage_key else [])
    )
    capability_coverage_aliases = unique_text_list(
        list(canonical_families.get("capability_coverage_aliases", []))
        + (record.get("capability_coverage_aliases", []) if isinstance(record.get("capability_coverage_aliases"), list) else [])
    )
    capability_template_aliases = unique_text_list(
        list(canonical_families.get("capability_template_aliases", []))
        + (record.get("capability_template_aliases", []) if isinstance(record.get("capability_template_aliases"), list) else [])
    )
    return {
        "coverage_key": coverage_key,
        "template_id": template_id,
        "coverage_families": coverage_families,
        "template_families": template_families,
        "capability_coverage_aliases": capability_coverage_aliases,
        "capability_template_aliases": capability_template_aliases,
        "resolution_coverage_keys": unique_text_list(
            list(canonical_families.get("resolution_coverage_aliases", []))
            + (record.get("legacy_coverage_aliases", []) if isinstance(record.get("legacy_coverage_aliases"), list) else [])
            + (record.get("binding_resolution_coverage_aliases", []) if isinstance(record.get("binding_resolution_coverage_aliases"), list) else [])
            + (record.get("binding_resolution_coverage_keys", []) if isinstance(record.get("binding_resolution_coverage_keys"), list) else [])
            + capability_coverage_aliases
            + [coverage_key, supplied_coverage_key, bound_primary_coverage_key]
        ),
        "resolution_template_ids": unique_text_list(
            list(canonical_families.get("resolution_template_aliases", []))
            + (record.get("legacy_template_aliases", []) if isinstance(record.get("legacy_template_aliases"), list) else [])
            + (record.get("binding_resolution_template_aliases", []) if isinstance(record.get("binding_resolution_template_aliases"), list) else [])
            + (record.get("binding_resolution_template_ids", []) if isinstance(record.get("binding_resolution_template_ids"), list) else [])
            + capability_template_aliases
            + [template_id, supplied_template_id, bound_primary_template_id]
            + ([fallback_template_id(coverage_key)] if coverage_key else [])
        ),
    }


def build_fallback_template(
    *,
    headline: str,
    suggestion: str,
    rationale: str,
    category: str,
    coverage_key: str,
    aggressiveness: str = "medium",
    confidence: str = "high",
) -> Dict[str, str]:
    normalized_coverage_key = normalize_template_key(coverage_key)
    return {
        "headline": headline,
        "suggestion": suggestion,
        "rationale": rationale,
        "source": "fallback",
        "category": category,
        "aggressiveness": aggressiveness,
        "confidence": confidence,
        "coverage_key": normalized_coverage_key,
        "template_id": fallback_template_id(normalized_coverage_key),
    }


def resolution_alias_key(kind: str, value: str) -> str:
    normalized_kind = str(kind or "").strip()
    normalized_value = normalize_template_key(value)
    return f"{normalized_kind}::{normalized_value}" if normalized_kind and normalized_value else ""


def legacy_resolution_aliases_for_fingerprint(fingerprint: Any) -> tuple[str, str]:
    payload = LEGACY_SUGGESTION_RESOLUTION_ALIASES.get(str(fingerprint or "").strip(), {})
    if not isinstance(payload, dict):
        return "", ""
    return normalize_template_keys(
        payload.get("coverage_key"),
        payload.get("template_id"),
        mirror=True,
    )


def legacy_resolution_fingerprints_for_alias(coverage_key: Any, template_id: Any) -> List[str]:
    normalized_coverage_key, normalized_template_id = normalize_template_keys(
        coverage_key,
        template_id,
        mirror=True,
    )
    if not normalized_coverage_key and not normalized_template_id:
        return []
    exact_matches: List[str] = []
    resolution_matches: List[str] = []
    for fingerprint, payload in LEGACY_SUGGESTION_RESOLUTION_ALIASES.items():
        if not isinstance(payload, dict):
            continue
        alias_coverage_key, alias_template_id = normalize_template_keys(
            payload.get("coverage_key"),
            payload.get("template_id"),
            mirror=True,
        )
        direct_coverage_aliases = unique_text_list(
            ([alias_coverage_key] if alias_coverage_key else [])
            + normalize_resolution_alias_list(payload.get("legacy_coverage_aliases", []), kind="coverage_key")
            + normalize_resolution_alias_list(payload.get("capability_coverage_aliases", []), kind="coverage_key")
        )
        direct_template_aliases = unique_text_list(
            ([alias_template_id] if alias_template_id else [])
            + normalize_resolution_alias_list(payload.get("legacy_template_aliases", []), kind="template_id")
            + normalize_resolution_alias_list(payload.get("capability_template_aliases", []), kind="template_id")
        )
        resolution_coverage_aliases = unique_text_list(
            direct_coverage_aliases
            + normalize_resolution_alias_list(payload.get("resolution_coverage_aliases", []), kind="coverage_key")
            + normalize_resolution_alias_list(payload.get("resolution_coverage_keys", []), kind="coverage_key")
        )
        resolution_template_aliases = unique_text_list(
            direct_template_aliases
            + normalize_resolution_alias_list(payload.get("resolution_template_aliases", []), kind="template_id")
            + normalize_resolution_alias_list(payload.get("resolution_template_ids", []), kind="template_id")
        )
        if (
            normalized_coverage_key
            and normalized_coverage_key in direct_coverage_aliases
        ) or (
            normalized_template_id
            and normalized_template_id in direct_template_aliases
        ):
            exact_matches.append(str(fingerprint).strip())
            continue
        if (
            normalized_coverage_key
            and normalized_coverage_key in resolution_coverage_aliases
        ) or (
            normalized_template_id
            and normalized_template_id in resolution_template_aliases
        ):
            resolution_matches.append(str(fingerprint).strip())
    if (
        normalized_coverage_key in SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_COVERAGE_ALIASES
        or normalized_template_id in SELF_ITERATE_START_CONTRACT_LINEAGE_BRIDGE_TEMPLATE_ALIASES
    ):
        exact_matches.extend(SELF_ITERATE_START_CONTRACT_BRIDGE_FINGERPRINTS)
    if (
        normalized_coverage_key in TICK_RUN_ADVANCED_RECEIPT_HISTORY_BRIDGE_COVERAGE_ALIASES
        or normalized_template_id in TICK_RUN_ADVANCED_RECEIPT_HISTORY_BRIDGE_TEMPLATE_ALIASES
    ):
        exact_matches.extend(TICK_RUN_ADVANCED_RECEIPT_BRIDGE_FINGERPRINTS)
    if (
        normalized_coverage_key in TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_FAMILY_ALIASES
        or normalized_template_id in TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_FAMILY_TEMPLATE_ALIASES
    ):
        exact_matches.extend(TICK_RUN_ADVANCED_RECEIPT_BRIDGE_FINGERPRINTS)
    if (
        normalized_coverage_key in TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_ALIASES
        or normalized_template_id in TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_TEMPLATE_ALIASES
    ):
        exact_matches.extend(TICK_RUN_ADVANCED_RECEIPT_BRIDGE_FINGERPRINTS)
    return normalize_fingerprint_list(exact_matches or resolution_matches)


def parse_event_ts(value: Any) -> Optional[dt.datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = dt.datetime.fromisoformat(text)
    except Exception:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def resolve_collect_summary_generated_at(
    generated_at: Any,
    *,
    board_path: Any = "",
    board_watermark: Any = "",
    input_watermark: Any = "",
) -> str:
    direct = str(generated_at or "").strip()
    if direct:
        return direct
    for candidate in (board_watermark, input_watermark):
        parsed = parse_event_ts(candidate)
        if parsed is not None:
            return parsed.isoformat()
    return isoformat_utc_from_path_mtime(board_path)


def normalize_resolution_alias_list(values: Any, *, kind: str) -> List[str]:
    if isinstance(values, (str, bytes)):
        raw_values = [values]
    elif isinstance(values, (list, tuple, set)):
        raw_values = list(values)
    else:
        raw_values = []
    normalized: List[str] = []
    for raw in raw_values:
        if kind == "coverage_key":
            normalized_value, _ = normalize_template_keys(raw, "", mirror=False)
        elif kind == "template_id":
            _, normalized_value = normalize_template_keys("", raw, mirror=False)
        else:
            raise ValueError(f"unsupported alias kind: {kind}")
        if normalized_value:
            normalized.append(normalized_value)
    return unique_text_list(normalized)


def prune_old_logs(root: Optional[Path] = None, retention_days: int = RETENTION_DAYS) -> None:
    cutoff = now_utc() - dt.timedelta(days=retention_days)
    active_root = root or log_root()
    if not active_root.exists():
        return
    for path in sorted(active_root.rglob("*")):
        try:
            if not path.is_file():
                continue
            modified = dt.datetime.fromtimestamp(path.stat().st_mtime, tz=dt.timezone.utc)
            if modified < cutoff:
                path.unlink()
        except Exception:
            continue
    for relative_root, keep_latest in SPECIAL_LOG_FILE_LIMITS.items():
        capped_root = active_root / relative_root
        if keep_latest < 0 or not capped_root.exists():
            continue
        files: List[Path] = []
        for path in capped_root.rglob("*"):
            try:
                if path.is_file():
                    files.append(path)
            except Exception:
                continue
        files.sort(key=lambda item: item.stat().st_mtime, reverse=True)
        for path in files[keep_latest:]:
            try:
                path.unlink()
            except Exception:
                continue
    for path in sorted(active_root.rglob("*"), reverse=True):
        try:
            if path.is_dir() and not any(path.iterdir()):
                path.rmdir()
        except Exception:
            continue


def prune_stamp_path(root: Optional[Path] = None) -> Path:
    active_root = root or log_root()
    return active_root / "_maintenance" / "prune.stamp"


def prune_old_logs_if_due(
    root: Optional[Path] = None,
    retention_days: int = RETENTION_DAYS,
    min_interval_seconds: int = PRUNE_MIN_INTERVAL_SECONDS,
) -> bool:
    active_root = root or log_root()
    if min_interval_seconds <= 0:
        prune_old_logs(active_root, retention_days=retention_days)
        stamp_path = prune_stamp_path(active_root)
        stamp_path.parent.mkdir(parents=True, exist_ok=True)
        stamp_path.write_text(now_utc().isoformat() + "\n", encoding="utf-8")
        return True

    stamp_path = prune_stamp_path(active_root)
    lock_path = stamp_path.with_suffix(stamp_path.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            now = now_utc()
            last_run_at: Optional[dt.datetime] = None
            if stamp_path.exists():
                try:
                    stamp_text = stamp_path.read_text(encoding="utf-8").strip()
                    if stamp_text:
                        last_run_at = parse_datetime(stamp_text)
                except Exception:
                    last_run_at = None
                if last_run_at is None:
                    try:
                        last_run_at = dt.datetime.fromtimestamp(stamp_path.stat().st_mtime, tz=dt.timezone.utc)
                    except Exception:
                        last_run_at = None
            if last_run_at is not None:
                age_seconds = max((now - last_run_at).total_seconds(), 0.0)
                if age_seconds < float(min_interval_seconds):
                    return False
            prune_old_logs(active_root, retention_days=retention_days)
            stamp_path.parent.mkdir(parents=True, exist_ok=True)
            stamp_path.write_text(now.isoformat() + "\n", encoding="utf-8")
            return True
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def task_log_dir(task: str, started_at: Optional[dt.datetime] = None) -> Path:
    moment = started_at or now_utc()
    return log_root() / slugify(task) / moment.strftime("%Y") / moment.strftime("%m")


def create_session(task: str, run_id: str = "", meta: Optional[Dict[str, Any]] = None) -> Path:
    prune_old_logs_if_due()
    started_at = now_utc()
    directory = task_log_dir(task, started_at)
    directory.mkdir(parents=True, exist_ok=True)
    suffix = slugify(run_id or str(os.getpid()))
    stem = f"{started_at.strftime('%Y%m%d-%H%M%S')}-{slugify(task)}-{suffix}"
    session_path = directory / f"{stem}.jsonl"
    append_event(
        session_path,
        "info",
        "session started",
        {
            "task": task,
            "run_id": run_id,
            "created_at": started_at.isoformat(),
            "meta": meta or {},
        },
    )
    return session_path


def update_session_meta(session_path: Path, meta_updates: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if not isinstance(meta_updates, dict) or not meta_updates:
        return load_session_meta(session_path)
    current = load_session_meta(session_path)
    merged_meta = merge_session_meta_values(current.get("meta"), meta_updates)
    context_meta = dict(meta_updates)
    cancel_receipt_context = synthesize_cancel_receipt_session_meta(meta_updates)
    if cancel_receipt_context:
        for key, value in cancel_receipt_context.items():
            if isinstance(value, dict):
                nested = dict(context_meta.get(key) or {}) if isinstance(context_meta.get(key), dict) else {}
                nested.update(value)
                context_meta[key] = nested
                continue
            if isinstance(value, list):
                context_meta[key] = list(value)
                continue
            context_meta[key] = value
    shared_verdict_context = synthesize_shared_verdict_session_meta(meta_updates)
    if shared_verdict_context:
        for key, value in shared_verdict_context.items():
            if isinstance(value, dict):
                nested = dict(context_meta.get(key) or {}) if isinstance(context_meta.get(key), dict) else {}
                nested.update(value)
                context_meta[key] = nested
                continue
            if isinstance(value, list):
                context_meta[key] = list(value)
                continue
            context_meta[key] = value
    stage_receipt_context = synthesize_stage_receipt_session_meta(meta_updates)
    if stage_receipt_context:
        for key, value in stage_receipt_context.items():
            if isinstance(value, dict):
                nested = dict(context_meta.get(key) or {}) if isinstance(context_meta.get(key), dict) else {}
                nested.update(value)
                context_meta[key] = nested
                continue
            if isinstance(value, list):
                context_meta[key] = list(value)
                continue
            context_meta[key] = value
    failure_receipt_context = synthesize_failure_receipt_session_meta(meta_updates)
    if failure_receipt_context:
        for key, value in failure_receipt_context.items():
            if isinstance(value, dict):
                nested = dict(context_meta.get(key) or {}) if isinstance(context_meta.get(key), dict) else {}
                nested.update(value)
                context_meta[key] = nested
                continue
            if isinstance(value, list):
                context_meta[key] = list(value)
                continue
            context_meta[key] = value
    contract_evidence_seed = meta_updates.get("contract_evidence")
    if not contract_evidence_seed and isinstance(failure_receipt_context.get("failure_receipt"), dict):
        contract_evidence_seed = [failure_receipt_context.get("failure_receipt")]
    contract_evidence_context = normalize_contract_evidence_list(contract_evidence_seed, context_meta)
    if contract_evidence_context:
        context_meta["contract_evidence"] = contract_evidence_context
    context: Dict[str, Any] = {"meta": context_meta if context_meta else dict(meta_updates)}
    task = str(current.get("task", "")).strip()
    run_id = str(current.get("run_id", "")).strip()
    if task:
        context["task"] = task
    if run_id:
        context["run_id"] = run_id
    append_event(session_path, "info", "session meta updated", context)
    merged = dict(current) if isinstance(current, dict) else {}
    merged["meta"] = merged_meta
    return merged


def merge_collect_summary_values(base_summary: Any, updates_summary: Any) -> Dict[str, Any]:
    merged = dict(base_summary) if isinstance(base_summary, dict) else {}
    if not isinstance(updates_summary, dict):
        return normalize_finish_collect_summary({"collect_summary": merged}) if merged else {}
    for key, value in updates_summary.items():
        if key == "counts" and isinstance(value, dict) and isinstance(merged.get("counts"), dict):
            nested = dict(merged.get("counts") or {})
            nested.update(value)
            merged[key] = nested
        elif isinstance(value, dict) and isinstance(merged.get(key), dict):
            nested = dict(merged.get(key) or {})
            nested.update(value)
            merged[key] = nested
        else:
            merged[key] = value
    counts = merged.get("counts") if isinstance(merged.get("counts"), dict) else {}
    if counts:
        alias_to_key = {
            "total": "group_count",
            "covered": "covered_group_count",
            "open": "open_group_count",
            "actionable": "actionable_group_count",
            "low_signal": "low_signal_group_count",
        }
        for alias, key in alias_to_key.items():
            if alias in counts:
                merged[key] = counts.get(alias)
    return normalize_finish_collect_summary({"collect_summary": merged})


COLLECT_SUMMARY_SESSION_META_KEYS = (
    "summary_kind",
    "summary_version",
    "generated_at",
    "board_path",
    "payload_path",
    "board_generated_at",
    "board_snapshot_source",
    "review_input_source",
    "watermark_source",
    "board_watermark",
    "input_watermark",
    "previous_generated_at",
    "previous_board_generated_at",
    "previous_payload_path",
    "previous_board_path",
    "previous_input_watermark",
    "previous_board_watermark",
    "board_stats",
    "counts",
    "group_count",
    "covered_group_count",
    "open_group_count",
    "actionable_group_count",
    "low_signal_group_count",
    "input_baseline",
    "previous_summary",
    "previous_collect_summary",
)


def build_collect_summary_input_baseline(summary: Any) -> Dict[str, Any]:
    source = summary if isinstance(summary, dict) else {}
    existing = source.get("input_baseline") if isinstance(source.get("input_baseline"), dict) else {}
    current = dict(existing.get("current") or {}) if isinstance(existing.get("current"), dict) else {}
    previous = dict(existing.get("previous") or {}) if isinstance(existing.get("previous"), dict) else {}
    current_counts = source.get("counts") if isinstance(source.get("counts"), dict) else {}
    current_board_stats = source.get("board_stats") if isinstance(source.get("board_stats"), dict) else {}
    previous_summary = (
        source.get("previous_collect_summary")
        if isinstance(source.get("previous_collect_summary"), dict)
        else source.get("previous_summary")
        if isinstance(source.get("previous_summary"), dict)
        else {}
    )
    previous_counts = previous_summary.get("counts") if isinstance(previous_summary.get("counts"), dict) else {}
    previous_board_stats = (
        previous_summary.get("board_stats") if isinstance(previous_summary.get("board_stats"), dict) else {}
    )

    def _merge_defaults(target: Dict[str, Any], defaults: Dict[str, Any]) -> Dict[str, Any]:
        merged = dict(target)
        for key, value in defaults.items():
            if isinstance(value, dict):
                if not value:
                    continue
                nested = dict(merged.get(key) or {}) if isinstance(merged.get(key), dict) else {}
                for nested_key, nested_value in value.items():
                    if has_summary_value(nested_value) and not has_summary_value(nested.get(nested_key)):
                        nested[nested_key] = nested_value
                if nested:
                    merged[key] = nested
                continue
            if has_summary_value(value) and not has_summary_value(merged.get(key)):
                merged[key] = value
        return merged

    current = _merge_defaults(
        current,
        {
            "board_path": str(source.get("board_path", "") or "").strip(),
            "payload_path": str(source.get("payload_path", "") or "").strip(),
            "board_generated_at": str(source.get("board_generated_at", "") or "").strip(),
            "board_snapshot_source": str(source.get("board_snapshot_source", "") or "").strip(),
            "review_input_source": str(source.get("review_input_source", "") or "").strip(),
            "watermark_source": str(source.get("watermark_source", "") or "").strip(),
            "board_watermark": str(source.get("board_watermark", "") or "").strip(),
            "input_watermark": str(source.get("input_watermark", "") or "").strip(),
            "counts": dict(current_counts),
            "board_stats": dict(current_board_stats),
        },
    )
    previous = _merge_defaults(
        previous,
        {
            "board_path": str(source.get("previous_board_path", "") or "").strip(),
            "payload_path": str(source.get("previous_payload_path", "") or "").strip(),
            "board_generated_at": str(source.get("previous_board_generated_at", "") or "").strip(),
            "board_snapshot_source": str(
                source.get("previous_board_snapshot_source", "")
                or previous_summary.get("board_snapshot_source", "")
                or ""
            ).strip(),
            "review_input_source": str(
                source.get("previous_review_input_source", "")
                or previous_summary.get("review_input_source", "")
                or ""
            ).strip(),
            "watermark_source": str(
                source.get("previous_watermark_source", "")
                or previous_summary.get("watermark_source", "")
                or ""
            ).strip(),
            "board_watermark": str(source.get("previous_board_watermark", "") or "").strip(),
            "input_watermark": str(source.get("previous_input_watermark", "") or "").strip(),
            "counts": dict(previous_counts),
            "board_stats": dict(previous_board_stats),
        },
    )
    baseline = dict(existing)
    if current:
        baseline["current"] = current
    if previous:
        baseline["previous"] = previous
    return baseline


def synthesize_collect_summary_session_meta(meta: Any) -> Dict[str, Any]:
    if not isinstance(meta, dict) or not meta:
        return {}
    candidate = normalize_finish_collect_summary(meta)
    if not candidate:
        return {}
    if str(meta.get("snapshot_kind", "")).strip() == "self_iterate_collect":
        return candidate
    counts = candidate.get("counts") if isinstance(candidate.get("counts"), dict) else {}
    core_fields_present = all(
        has_summary_value(candidate.get(key))
        for key in ("board_path", "payload_path", "board_generated_at", "review_input_source")
    )
    watermark_present = any(
        has_summary_value(candidate.get(key))
        for key in (
            "board_watermark",
            "input_watermark",
            "previous_board_path",
            "previous_generated_at",
            "previous_board_generated_at",
            "previous_input_watermark",
            "previous_board_watermark",
        )
    )
    count_fields_present = all(
        has_summary_value(candidate.get(key)) or has_summary_value(counts.get(alias))
        for key, alias in (
            ("open_group_count", "open"),
            ("covered_group_count", "covered"),
            ("actionable_group_count", "actionable"),
            ("low_signal_group_count", "low_signal"),
        )
    )
    if core_fields_present and watermark_present and count_fields_present:
        return candidate
    return {}


def synthesize_self_iterate_start_session_meta(meta: Any) -> Dict[str, Any]:
    if not isinstance(meta, dict) or not meta:
        return {}
    result: Dict[str, Any] = {}
    contract = normalize_self_iterate_start_contract(
        meta.get("self_iterate_start_contract")
        if isinstance(meta.get("self_iterate_start_contract"), dict)
        else meta
    )
    if contract:
        result["self_iterate_start_contract"] = dict(contract)
        for key, value in contract.items():
            current = result.get(key)
            if key not in result or current in ("", None) or current == {}:
                result[key] = value
    bridge = normalize_self_iterate_start_lineage_bridge(
        meta.get("self_iterate_start_lineage_bridge")
        if isinstance(meta.get("self_iterate_start_lineage_bridge"), dict)
        else ({**meta, "self_iterate_start_contract": contract} if contract else {})
    )
    if bridge:
        if isinstance(result.get("self_iterate_start_contract"), dict):
            result["self_iterate_start_contract"] = {
                **result["self_iterate_start_contract"],
                "self_iterate_start_lineage_bridge": dict(bridge),
                "lineage_bridge": dict(bridge),
                "bridge": dict(bridge),
            }
        result["self_iterate_start_lineage_bridge"] = dict(bridge)
        result["lineage_bridge"] = dict(bridge)
        result["bridge"] = dict(bridge)
        bridge_promotions = {
            "lineage_bridge_coverage_key": "coverage_key",
            "lineage_bridge_template_id": "template_id",
            "bridge_kind": "bridge_kind",
            "canonical_coverage_key": "canonical_coverage_key",
            "canonical_template_id": "canonical_template_id",
            "created_run_id": "created_run_id",
            "source_repo": "source_repo",
            "start_stage": "start_stage",
            "source_lineage_bridge_coverage_key": "source_lineage_bridge_coverage_key",
            "source_lineage_bridge_template_id": "source_lineage_bridge_template_id",
            "entrypoint_mode": "entrypoint_mode",
            "trigger_reason": "trigger_reason",
            "expected_next_stage": "expected_next_stage",
            "decision": "decision",
            "reason_code": "reason_code",
            "trigger_source": "trigger_source",
            "handoff_token": "handoff_token",
            "resume_token": "resume_token",
            "compatibility_mode": "compatibility_mode",
            "self_iterate_start_contract_path": "self_iterate_start_contract_path",
            "startup_contract_path": "startup_contract_path",
            "idempotency_key": "idempotency_key",
            "source_cursor": "source_cursor",
            "handled_cursor": "handled_cursor",
            "next_poll_hint": "next_poll_hint",
            "blocking_key": "blocking_key",
            "parent_run_id": "parent_run_id",
            "lineage_parent_run_id": "lineage_parent_run_id",
            "lineage_mode": "lineage_mode",
        }
        for key, source_key in bridge_promotions.items():
            current = result.get(key)
            promoted = bridge.get(source_key)
            if (key not in result or current in ("", None) or current == {}) and has_summary_value(promoted):
                result[key] = promoted
        bridge_list_promotions = {
            "lineage_bridge_coverage_families": "lineage_bridge_coverage_families",
            "lineage_bridge_template_families": "lineage_bridge_template_families",
            "lineage_bridge_resolution_coverage_aliases": "lineage_bridge_resolution_coverage_aliases",
            "lineage_bridge_resolution_template_aliases": "lineage_bridge_resolution_template_aliases",
            "lineage_bridge_resolution_coverage_keys": "lineage_bridge_resolution_coverage_keys",
            "lineage_bridge_resolution_template_ids": "lineage_bridge_resolution_template_ids",
            "bridge_coverage_families": "bridge_coverage_families",
            "bridge_template_families": "bridge_template_families",
            "bridge_resolution_coverage_aliases": "bridge_resolution_coverage_aliases",
            "bridge_resolution_coverage_keys": "bridge_resolution_coverage_keys",
            "bridge_resolution_template_aliases": "bridge_resolution_template_aliases",
            "bridge_resolution_template_ids": "bridge_resolution_template_ids",
        }
        for key, source_key in bridge_list_promotions.items():
            current = result.get(key)
            promoted = bridge.get(source_key)
            if (key not in result or not isinstance(current, list) or not current) and isinstance(promoted, list) and promoted:
                result[key] = list(promoted)
        lineage_payload = build_self_iterate_start_lineage_payload(
            {**meta, **result},
            contract=result.get("self_iterate_start_contract"),
            bridge=bridge,
        )
        if lineage_payload:
            result["lineage"] = dict(lineage_payload)
            if isinstance(result.get("self_iterate_start_contract"), dict):
                result["self_iterate_start_contract"] = {
                    **result["self_iterate_start_contract"],
                    "lineage": dict(lineage_payload),
                }
    if not contract and not bridge:
        return {}
    bridge_coverage_key = str(
        bridge.get("coverage_key")
        or bridge.get("lineage_bridge_coverage_key")
        or ""
    ).strip()
    bridge_template_id = str(
        bridge.get("template_id")
        or bridge.get("lineage_bridge_template_id")
        or ""
    ).strip()
    if not has_summary_value(result.get("coverage_key")):
        result["coverage_key"] = "self_iterate_start_contract"
    if not has_summary_value(result.get("template_id")):
        result["template_id"] = "fallback.self_iterate_start_contract"
    coverage_families = unique_text_list(
        (result.get("coverage_families", []) if isinstance(result.get("coverage_families"), list) else [])
        + (meta.get("coverage_families", []) if isinstance(meta.get("coverage_families"), list) else [])
        + (
            result.get("lineage_bridge_coverage_families", [])
            if isinstance(result.get("lineage_bridge_coverage_families"), list)
            else []
        )
        + (
            meta.get("lineage_bridge_coverage_families", [])
            if isinstance(meta.get("lineage_bridge_coverage_families"), list)
            else []
        )
        + ["self_iterate_start_contract", bridge_coverage_key]
    )
    template_families = unique_text_list(
        (result.get("template_families", []) if isinstance(result.get("template_families"), list) else [])
        + (meta.get("template_families", []) if isinstance(meta.get("template_families"), list) else [])
        + (
            result.get("lineage_bridge_template_families", [])
            if isinstance(result.get("lineage_bridge_template_families"), list)
            else []
        )
        + (
            meta.get("lineage_bridge_template_families", [])
            if isinstance(meta.get("lineage_bridge_template_families"), list)
            else []
        )
        + ["fallback.self_iterate_start_contract", bridge_template_id]
    )
    resolution_coverage_aliases = unique_text_list(
        (
            result.get("resolution_coverage_aliases", [])
            if isinstance(result.get("resolution_coverage_aliases"), list)
            else []
        )
        + (
            meta.get("resolution_coverage_aliases", [])
            if isinstance(meta.get("resolution_coverage_aliases"), list)
            else []
        )
        + (
            result.get("lineage_bridge_resolution_coverage_aliases", [])
            if isinstance(result.get("lineage_bridge_resolution_coverage_aliases"), list)
            else []
        )
        + (
            meta.get("lineage_bridge_resolution_coverage_aliases", [])
            if isinstance(meta.get("lineage_bridge_resolution_coverage_aliases"), list)
            else []
        )
        + ["self_iterate_start_contract", bridge_coverage_key]
    )
    resolution_template_aliases = unique_text_list(
        (
            result.get("resolution_template_aliases", [])
            if isinstance(result.get("resolution_template_aliases"), list)
            else []
        )
        + (
            meta.get("resolution_template_aliases", [])
            if isinstance(meta.get("resolution_template_aliases"), list)
            else []
        )
        + (
            result.get("lineage_bridge_resolution_template_aliases", [])
            if isinstance(result.get("lineage_bridge_resolution_template_aliases"), list)
            else []
        )
        + (
            meta.get("lineage_bridge_resolution_template_aliases", [])
            if isinstance(meta.get("lineage_bridge_resolution_template_aliases"), list)
            else []
        )
        + ["fallback.self_iterate_start_contract", bridge_template_id]
    )
    if coverage_families:
        result["coverage_families"] = coverage_families
    if template_families:
        result["template_families"] = template_families
    if resolution_coverage_aliases:
        result["resolution_coverage_aliases"] = resolution_coverage_aliases
        result["resolution_coverage_keys"] = list(resolution_coverage_aliases)
    if resolution_template_aliases:
        result["resolution_template_aliases"] = resolution_template_aliases
        result["resolution_template_ids"] = list(resolution_template_aliases)
    if isinstance(result.get("lineage_bridge_coverage_families"), list) and result.get("lineage_bridge_coverage_families"):
        result["bridge_coverage_families"] = list(result["lineage_bridge_coverage_families"])
    if isinstance(result.get("lineage_bridge_template_families"), list) and result.get("lineage_bridge_template_families"):
        result["bridge_template_families"] = list(result["lineage_bridge_template_families"])
    if (
        isinstance(result.get("lineage_bridge_resolution_coverage_aliases"), list)
        and result.get("lineage_bridge_resolution_coverage_aliases")
    ):
        result["lineage_bridge_resolution_coverage_keys"] = list(result["lineage_bridge_resolution_coverage_aliases"])
        result["bridge_resolution_coverage_aliases"] = list(result["lineage_bridge_resolution_coverage_aliases"])
        result["bridge_resolution_coverage_keys"] = list(result["lineage_bridge_resolution_coverage_aliases"])
    if (
        isinstance(result.get("lineage_bridge_resolution_template_aliases"), list)
        and result.get("lineage_bridge_resolution_template_aliases")
    ):
        result["lineage_bridge_resolution_template_ids"] = list(result["lineage_bridge_resolution_template_aliases"])
        result["bridge_resolution_template_aliases"] = list(result["lineage_bridge_resolution_template_aliases"])
        result["bridge_resolution_template_ids"] = list(result["lineage_bridge_resolution_template_aliases"])
    return result


def normalize_shared_confidence_weight_value(value: Any) -> Optional[float]:
    if value in ("", None):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if parsed < 0:
        parsed = 0.0
    if parsed > 1:
        parsed = 1.0
    return round(parsed, 4)


def normalize_shared_failure_origin(value: Any) -> str:
    normalized = first_nonempty_text(value).lower()
    if normalized in SHARED_FAILURE_ORIGINS:
        return normalized
    return ""


def normalize_shared_blocking_level(value: Any) -> str:
    normalized = first_nonempty_text(value).lower()
    if normalized in SHARED_BLOCKING_LEVELS:
        return normalized
    return ""


def infer_shared_failure_origin(value: Dict[str, Any]) -> str:
    if not isinstance(value, dict):
        return "unknown"
    explicit_origin = normalize_shared_failure_origin(value.get("failure_origin"))
    if explicit_origin:
        return explicit_origin
    parse_failure_reason_code = first_nonempty_text(value.get("parse_failure_reason_code")).lower()
    if parse_failure_reason_code and parse_failure_reason_code != "verified_poc_runtime_output":
        return "parse_failure"
    verdict = first_nonempty_text(value.get("verdict")).lower()
    status_family = first_nonempty_text(value.get("status_family")).lower()
    observed_state = first_nonempty_text(value.get("observed_state")).lower()
    hint_text = " ".join(
        item
        for item in (
            first_nonempty_text(value.get("reason_code")).lower(),
            first_nonempty_text(value.get("failure_class")).lower(),
            first_nonempty_text(value.get("skip_reason_family")).lower(),
            first_nonempty_text(value.get("conflict_reason")).lower(),
            first_nonempty_text(value.get("reason")).lower(),
            observed_state,
        )
        if item
    )
    if any(token in hint_text for token in SHARED_FAILURE_ORIGIN_TOKEN_ALIASES["dependency_capacity"]):
        return "dependency_capacity"
    if any(token in hint_text for token in SHARED_FAILURE_ORIGIN_TOKEN_ALIASES["tool_constraint"]):
        return "tool_constraint"
    if any(token in hint_text for token in SHARED_FAILURE_ORIGIN_TOKEN_ALIASES["port_policy"]):
        return "port_policy"
    if any(token in hint_text for token in SHARED_FAILURE_ORIGIN_TOKEN_ALIASES["client_constraint"]):
        return "client_constraint"
    if status_family == "4xx" and any(token in hint_text for token in ("forbidden", "denied", "blocked", "unauthorized")):
        return "client_constraint"
    if any(token in hint_text for token in SHARED_FAILURE_ORIGIN_TOKEN_ALIASES["server_failure"]) or status_family == "5xx":
        return "server_failure"
    if verdict == "pass":
        return "none"
    return "unknown"


def infer_shared_blocking(value: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {"level": "none", "is_blocking": False, "failure_origin": "unknown"}
    explicit_blocking = value.get("blocking") if isinstance(value.get("blocking"), dict) else {}
    failure_origin = normalize_shared_failure_origin(explicit_blocking.get("failure_origin")) or infer_shared_failure_origin(value)
    explicit_level = normalize_shared_blocking_level(explicit_blocking.get("level"))
    if explicit_level:
        level = explicit_level
    elif failure_origin in SHARED_HARD_BLOCKING_FAILURE_ORIGINS:
        level = "hard"
    elif failure_origin in SHARED_SOFT_BLOCKING_FAILURE_ORIGINS:
        level = "soft"
    else:
        level = "none"
    explicit_is_blocking = explicit_blocking.get("is_blocking")
    is_blocking = bool(explicit_is_blocking) if isinstance(explicit_is_blocking, bool) else level != "none"
    normalized: Dict[str, Any] = {
        "level": level,
        "is_blocking": is_blocking,
        "failure_origin": failure_origin,
    }
    reason_code = first_nonempty_text(explicit_blocking.get("reason_code"), value.get("reason_code"))
    if not reason_code and failure_origin == "parse_failure":
        reason_code = first_nonempty_text(value.get("parse_failure_reason_code"))
    if reason_code:
        normalized["reason_code"] = reason_code
    failure_class = first_nonempty_text(explicit_blocking.get("failure_class"), value.get("failure_class"))
    if failure_class:
        normalized["failure_class"] = failure_class
    return normalized


def infer_shared_confidence_weight(value: Dict[str, Any]) -> float:
    if not isinstance(value, dict):
        return 0.0
    explicit_weight = normalize_shared_confidence_weight_value(value.get("confidence_weight"))
    if explicit_weight is not None:
        return explicit_weight
    explicit_confidence = normalize_shared_confidence_weight_value(value.get("confidence"))
    if explicit_confidence is not None:
        return explicit_confidence
    probe_kind = first_nonempty_text(value.get("probe_kind")).lower()
    base_weight = SHARED_PROBE_CONFIDENCE_DEFAULTS.get(probe_kind, 0.7)
    failure_origin = infer_shared_failure_origin(value)
    if failure_origin in SHARED_FAILURE_ORIGIN_CONFIDENCE_CAPS:
        base_weight = min(base_weight, SHARED_FAILURE_ORIGIN_CONFIDENCE_CAPS[failure_origin])
    verdict = first_nonempty_text(value.get("verdict")).lower()
    if verdict == "fail" and failure_origin == "none":
        base_weight = min(base_weight, 0.45)
    return round(base_weight, 4)


def select_shared_verdict_primary_observation(
    observations: Sequence[Dict[str, Any]],
    *,
    fallback_focus: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    normalized_observations = [dict(item) for item in observations if isinstance(item, dict)]
    for level in ("hard", "soft"):
        for item in normalized_observations:
            blocking = item.get("blocking") if isinstance(item.get("blocking"), dict) else {}
            if normalize_shared_blocking_level(blocking.get("level")) == level:
                return item
    focus = dict(fallback_focus or {}) if isinstance(fallback_focus, dict) else {}
    if focus:
        return focus
    for item in normalized_observations:
        if normalize_shared_failure_origin(item.get("failure_origin")) not in {"", "none"}:
            return item
    return normalized_observations[0] if normalized_observations else {}


def build_shared_verdict_annotation_bundle(
    observations: Sequence[Dict[str, Any]],
    *,
    focus: Optional[Dict[str, Any]] = None,
    local_verdict: Optional[Dict[str, Any]] = None,
    existing: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    normalized_observations = [dict(item) for item in observations if isinstance(item, dict)]
    primary = select_shared_verdict_primary_observation(normalized_observations, fallback_focus=focus)
    failure_origin = normalize_shared_failure_origin((existing or {}).get("failure_origin")) or infer_shared_failure_origin(primary)
    blocking_counts = {level: 0 for level in SHARED_BLOCKING_LEVELS}
    for item in normalized_observations:
        blocking = item.get("blocking") if isinstance(item.get("blocking"), dict) else {}
        level = normalize_shared_blocking_level(blocking.get("level")) or "none"
        blocking_counts[level] = blocking_counts.get(level, 0) + 1
    aggregate_level = "none"
    for level in ("hard", "soft", "none"):
        if blocking_counts.get(level):
            aggregate_level = level
            break
    base_weight = None
    if isinstance(local_verdict, dict):
        base_weight = normalize_shared_confidence_weight_value(local_verdict.get("confidence_weight"))
        if base_weight is None:
            base_weight = normalize_shared_confidence_weight_value(local_verdict.get("confidence"))
    if base_weight is None:
        explicit_existing_weight = normalize_shared_confidence_weight_value((existing or {}).get("confidence_weight"))
        if explicit_existing_weight is not None:
            base_weight = explicit_existing_weight
    if base_weight is None and normalized_observations:
        average = sum(
            normalize_shared_confidence_weight_value(item.get("confidence_weight")) or 0.0
            for item in normalized_observations
        ) / len(normalized_observations)
        base_weight = round(average, 4)
    if base_weight is None:
        base_weight = 0.0
    blocking = infer_shared_blocking(
        {
            **primary,
            **({"failure_origin": failure_origin} if failure_origin else {}),
            "blocking": {
                **((existing or {}).get("blocking") if isinstance((existing or {}).get("blocking"), dict) else {}),
                "level": aggregate_level,
                "is_blocking": aggregate_level != "none",
                "failure_origin": failure_origin,
            },
        }
    )
    if blocking_counts:
        blocking["counts"] = {key: value for key, value in blocking_counts.items() if value}
    return {
        "failure_origin": failure_origin,
        "blocking": blocking,
        "confidence_weight": round(float(base_weight), 4),
    }


def normalize_shared_verdict_observation(
    value: Any,
    *,
    fallback_window_started_at: str = "",
    fallback_window_ended_at: str = "",
) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    redirect_chain = unique_text_list(
        [
            *normalize_resolution_alias_list(value.get("redirect_chain", []), kind="coverage_key"),
            first_nonempty_text(value.get("url")),
            first_nonempty_text(value.get("final_url")),
        ]
    )
    final_url = first_nonempty_text(value.get("final_url"), redirect_chain[-1] if redirect_chain else "")
    verdict = first_nonempty_text(value.get("verdict")).lower()
    observed_state = first_nonempty_text(value.get("observed_state")) or "unknown"
    normalized: Dict[str, Any] = {
        "schema_version": normalize_finish_nonnegative_int(first_nonempty_text(value.get("schema_version"), "1")),
        "envelope_kind": first_nonempty_text(
            value.get("envelope_kind"),
            SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[1],
        ),
        "source_name": first_nonempty_text(value.get("source_name")),
        "probe_kind": first_nonempty_text(value.get("probe_kind")),
        "url": first_nonempty_text(value.get("url")),
        "url_role": first_nonempty_text(value.get("url_role")),
        "window_started_at": first_nonempty_text(value.get("window_started_at"), fallback_window_started_at),
        "window_ended_at": first_nonempty_text(value.get("window_ended_at"), fallback_window_ended_at),
        "observed_at": first_nonempty_text(
            value.get("observed_at"),
            value.get("window_ended_at"),
            value.get("window_started_at"),
            fallback_window_ended_at,
            fallback_window_started_at,
        ),
        "final_url": final_url,
        "redirect_chain": redirect_chain,
        "http_code": first_nonempty_text(value.get("http_code")),
        "status_family": first_nonempty_text(value.get("status_family")) or "n/a",
        "observed_state": observed_state,
        "verdict": verdict or "unknown",
        "conflict_reason": first_nonempty_text(value.get("conflict_reason")),
    }
    if "ok" in value:
        normalized["ok"] = bool(value.get("ok"))
    for key in (
        "title",
        "body_excerpt",
        "headers",
        "reason",
        "summary",
        "vuln_id",
        "severity",
        "result_file",
        "vuln_file",
    ):
        if has_summary_value(value.get(key)):
            normalized[key] = value.get(key)
    for key in ("markers", "key_evidence", "poc_files", "output_files", "valid_output_files"):
        if isinstance(value.get(key), list) and value.get(key):
            normalized[key] = list(value.get(key))
    for key in ("returncode", "redirect_count", "confidence"):
        if key in value and value.get(key) not in ("", None):
            normalized[key] = value.get(key)
    normalized["failure_origin"] = infer_shared_failure_origin({**value, **normalized})
    normalized["blocking"] = infer_shared_blocking({**value, **normalized})
    normalized["confidence_weight"] = infer_shared_confidence_weight({**value, **normalized})
    return normalized


def normalize_shared_verdict_window(
    value: Any,
    *,
    fallback_window_started_at: str = "",
    fallback_window_ended_at: str = "",
) -> Dict[str, Any]:
    source = dict(value or {}) if isinstance(value, dict) else {}
    started_at = first_nonempty_text(
        source.get("window_started_at"),
        fallback_window_started_at,
    )
    ended_at = first_nonempty_text(
        source.get("window_ended_at"),
        fallback_window_ended_at,
    )
    normalized: Dict[str, Any] = {
        "window_started_at": started_at,
        "window_ended_at": ended_at,
        "is_complete": bool(source.get("is_complete")) or bool(started_at and ended_at),
    }
    duration_ms = source.get("duration_ms")
    if duration_ms not in ("", None):
        normalized["duration_ms"] = normalize_finish_nonnegative_int(duration_ms)
        return normalized
    started_dt = parse_event_ts(started_at)
    ended_dt = parse_event_ts(ended_at)
    if started_dt is not None and ended_dt is not None:
        normalized["duration_ms"] = max(int((ended_dt - started_dt).total_seconds() * 1000), 0)
    return normalized


def normalize_shared_verdict_observation_summary(
    value: Any,
    observations: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    source = dict(value or {}) if isinstance(value, dict) else {}
    observed_total = len([item for item in observations if isinstance(item, dict)])
    normalized: Dict[str, Any] = {
        "total": normalize_finish_nonnegative_int(
            source.get("total", observed_total)
        ),
        "verdict_counts": normalize_finish_counter_map(source.get("verdict_counts")),
        "producer_counts": normalize_finish_counter_map(source.get("producer_counts")),
        "probe_kind_counts": normalize_finish_counter_map(source.get("probe_kind_counts")),
        "url_role_counts": normalize_finish_counter_map(source.get("url_role_counts")),
        "state_counts": normalize_finish_counter_map(source.get("state_counts")),
        "status_family_counts": normalize_finish_counter_map(source.get("status_family_counts")),
        "failure_origin_counts": normalize_finish_counter_map(source.get("failure_origin_counts")),
        "blocking_level_counts": normalize_finish_counter_map(source.get("blocking_level_counts")),
        "blocking_count": normalize_finish_nonnegative_int(source.get("blocking_count")),
        "confidence_weight_total": (
            normalize_shared_confidence_weight_value(source.get("confidence_weight_total"))
            if normalize_shared_confidence_weight_value(source.get("confidence_weight_total")) is not None
            else 0.0
        ),
        "confidence_weight_average": (
            normalize_shared_confidence_weight_value(source.get("confidence_weight_average"))
            if normalize_shared_confidence_weight_value(source.get("confidence_weight_average")) is not None
            else 0.0
        ),
    }
    observed_counts: Dict[str, Dict[str, int]] = {
        "verdict_counts": {},
        "producer_counts": {},
        "probe_kind_counts": {},
        "url_role_counts": {},
        "state_counts": {},
        "status_family_counts": {},
        "failure_origin_counts": {},
        "blocking_level_counts": {},
    }
    observed_blocking_count = 0
    observed_confidence_total = 0.0

    def _bump(container: Dict[str, int], key: Any) -> None:
        name = str(key or "").strip()
        if not name:
            return
        container[name] = normalize_finish_nonnegative_int(container.get(name)) + 1

    for item in observations:
        if not isinstance(item, dict):
            continue
        _bump(observed_counts["verdict_counts"], item.get("verdict", "unknown"))
        _bump(observed_counts["producer_counts"], item.get("source_name", ""))
        _bump(observed_counts["probe_kind_counts"], item.get("probe_kind", ""))
        _bump(observed_counts["url_role_counts"], item.get("url_role", ""))
        _bump(observed_counts["state_counts"], item.get("observed_state", ""))
        _bump(observed_counts["status_family_counts"], item.get("status_family", ""))
        _bump(observed_counts["failure_origin_counts"], item.get("failure_origin", ""))
        blocking = item.get("blocking") if isinstance(item.get("blocking"), dict) else {}
        blocking_level = normalize_shared_blocking_level(blocking.get("level")) or "none"
        _bump(observed_counts["blocking_level_counts"], blocking_level)
        if blocking_level != "none" or bool(blocking.get("is_blocking")):
            observed_blocking_count += 1
        observed_confidence_total = round(
            float(observed_confidence_total)
            + float(normalize_shared_confidence_weight_value(item.get("confidence_weight")) or 0.0),
            4,
        )
    for key, observed_map in observed_counts.items():
        merged = dict(normalized.get(key, {}))
        for name, count in observed_map.items():
            merged[name] = max(normalize_finish_nonnegative_int(merged.get(name)), count)
        normalized[key] = merged
    normalized["total"] = max(
        normalized["total"],
        sum(normalized["verdict_counts"].values()),
        observed_total,
    )
    normalized["blocking_count"] = max(normalize_finish_nonnegative_int(normalized.get("blocking_count")), observed_blocking_count)
    normalized["confidence_weight_total"] = round(
        max(float(normalized.get("confidence_weight_total") or 0.0), observed_confidence_total),
        4,
    )
    if normalized["total"]:
        normalized["confidence_weight_average"] = round(
            float(normalized.get("confidence_weight_total") or 0.0) / int(normalized["total"]),
            4,
        )
    return normalized


def normalize_shared_verdict_focus_observation(
    value: Any,
    *,
    fallback_focus: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    source = dict(value or {}) if isinstance(value, dict) else {}
    focus = dict(fallback_focus or {}) if isinstance(fallback_focus, dict) else {}
    normalized: Dict[str, Any] = {}
    for key in (
        "schema_version",
        "envelope_kind",
        "source_name",
        "probe_kind",
        "url",
        "url_role",
        "observed_at",
        "window_started_at",
        "window_ended_at",
        "final_url",
        "redirect_chain",
        "http_code",
        "status_family",
        "observed_state",
        "verdict",
        "conflict_reason",
        "ok",
        "failure_origin",
        "blocking",
        "confidence_weight",
    ):
        chosen = source.get(key)
        if chosen in ("", None, [], {}):
            chosen = focus.get(key)
        if chosen in ("", None, [], {}):
            continue
        if key == "schema_version":
            normalized[key] = normalize_finish_nonnegative_int(chosen)
        elif isinstance(chosen, list):
            normalized[key] = list(chosen)
        else:
            normalized[key] = chosen
    if "envelope_kind" not in normalized:
        normalized["envelope_kind"] = SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[1]
    if "schema_version" not in normalized:
        normalized["schema_version"] = 1
    normalized["failure_origin"] = normalize_shared_failure_origin(normalized.get("failure_origin")) or infer_shared_failure_origin(
        normalized
    )
    normalized["blocking"] = infer_shared_blocking(normalized)
    normalized["confidence_weight"] = infer_shared_confidence_weight(normalized)
    return normalized


def normalize_shared_observation_envelope(
    value: Any,
    *,
    fallback_receipt: Optional[Dict[str, Any]] = None,
    meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    meta_source = dict(meta or {}) if isinstance(meta, dict) else {}
    receipt_source = dict(fallback_receipt or {}) if isinstance(fallback_receipt, dict) else {}
    source = dict(value or {}) if isinstance(value, dict) else {}
    if not source and isinstance(receipt_source.get("shared_observation_envelope"), dict):
        source = dict(receipt_source.get("shared_observation_envelope") or {})
    if not source and isinstance(meta_source.get("shared_observation_envelope"), dict):
        source = dict(meta_source.get("shared_observation_envelope") or {})
    if not source:
        has_inline_observations = bool(
            (isinstance(receipt_source.get("observations"), list) and receipt_source.get("observations"))
            or (isinstance(meta_source.get("observations"), list) and meta_source.get("observations"))
        )
        has_inline_envelope_fields = bool(
            has_summary_value(receipt_source.get("shared_observation_envelope_path"))
            or has_summary_value(meta_source.get("shared_observation_envelope_path"))
            or has_summary_value(receipt_source.get("window_started_at"))
            or has_summary_value(receipt_source.get("window_ended_at"))
            or has_summary_value(receipt_source.get("final_url"))
            or has_summary_value(receipt_source.get("verdict"))
        )
        if not (has_inline_observations or has_inline_envelope_fields):
            return {}
        for key in (
            "schema_version",
            "envelope_kind",
            "run_id",
            "repo",
            "stage",
            "window_started_at",
            "window_ended_at",
            "observed_at",
            "observation_window",
            "final_url",
            "redirect_chain",
            "status_family",
            "observed_state",
            "verdict",
            "conflict_reason",
            "failure_origin",
            "blocking",
            "confidence_weight",
            "observations",
            "observation_count",
            "observation_sources",
            "observation_producers",
            "observation_summary",
            "focus_observation",
            "coverage_key",
            "template_id",
            "coverage_families",
            "template_families",
            "resolution_coverage_aliases",
            "resolution_template_aliases",
            "shared_observation_envelope_path",
            "shared_verdict_receipt_path",
            "next_stage",
            "stage_transition_target",
            "stage_transition_ready",
            "upstream_evidence",
            "local_verdict",
        ):
            if key in receipt_source:
                source[key] = receipt_source.get(key)
            elif key in meta_source:
                source[key] = meta_source.get(key)
    if not source:
        return {}
    window_started_at = first_nonempty_text(
        source.get("window_started_at"),
        receipt_source.get("window_started_at"),
        meta_source.get("window_started_at"),
    )
    window_ended_at = first_nonempty_text(
        source.get("window_ended_at"),
        receipt_source.get("window_ended_at"),
        meta_source.get("window_ended_at"),
    )
    observation_seed = (
        source.get("observations")
        if isinstance(source.get("observations"), list)
        else receipt_source.get("observations")
        if isinstance(receipt_source.get("observations"), list)
        else meta_source.get("observations")
        if isinstance(meta_source.get("observations"), list)
        else []
    )
    observations = [
        normalize_shared_verdict_observation(
            item,
            fallback_window_started_at=window_started_at,
            fallback_window_ended_at=window_ended_at,
        )
        for item in observation_seed
    ]
    observations = [item for item in observations if item]
    focus = next(
        (
            item
            for item in observations
            if str(item.get("verdict", "")).strip().lower() == "pass" and has_summary_value(item.get("final_url"))
        ),
        observations[0] if observations else {},
    )
    observation_window = normalize_shared_verdict_window(
        source.get("observation_window", receipt_source.get("observation_window")),
        fallback_window_started_at=window_started_at or first_nonempty_text(focus.get("window_started_at")),
        fallback_window_ended_at=window_ended_at or first_nonempty_text(focus.get("window_ended_at")),
    )
    focus_observation = normalize_shared_verdict_focus_observation(
        source.get("focus_observation", receipt_source.get("focus_observation")),
        fallback_focus=focus,
    )
    observation_summary = normalize_shared_verdict_observation_summary(
        source.get("observation_summary", receipt_source.get("observation_summary")),
        observations,
    )
    annotations = build_shared_verdict_annotation_bundle(
        observations,
        focus=focus_observation,
        local_verdict=source.get("local_verdict")
        if isinstance(source.get("local_verdict"), dict)
        else receipt_source.get("local_verdict")
        if isinstance(receipt_source.get("local_verdict"), dict)
        else None,
        existing=source,
    )
    observation_sources = unique_text_list(
        (list(source.get("observation_sources", [])) if isinstance(source.get("observation_sources"), list) else [])
        + (
            list(receipt_source.get("observation_sources", []))
            if isinstance(receipt_source.get("observation_sources"), list)
            else []
        )
        + [item.get("source_name", "") for item in observations]
    )
    observation_producers = unique_text_list(
        (list(source.get("observation_producers", [])) if isinstance(source.get("observation_producers"), list) else [])
        + (
            list(receipt_source.get("observation_producers", []))
            if isinstance(receipt_source.get("observation_producers"), list)
            else []
        )
        + observation_sources
    )
    next_stage = first_nonempty_text(
        source.get("next_stage"),
        source.get("stage_transition_target"),
        receipt_source.get("next_stage"),
        receipt_source.get("stage_transition_target"),
        meta_source.get("next_stage"),
        meta_source.get("stage_transition_target"),
    )
    explicit_stage_transition_ready = None
    for candidate in (
        source.get("stage_transition_ready"),
        receipt_source.get("stage_transition_ready"),
        meta_source.get("stage_transition_ready"),
    ):
        if isinstance(candidate, bool):
            explicit_stage_transition_ready = candidate
            break
    stage_transition_ready = (
        explicit_stage_transition_ready
        if explicit_stage_transition_ready is not None
        else bool(next_stage and first_nonempty_text(source.get("verdict"), focus.get("verdict"), "unknown").lower() == "pass")
    )
    normalized: Dict[str, Any] = {
        "schema_version": normalize_finish_nonnegative_int(first_nonempty_text(source.get("schema_version"), "1")),
        "envelope_kind": first_nonempty_text(source.get("envelope_kind"), SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[1]),
        "run_id": first_nonempty_text(source.get("run_id"), receipt_source.get("run_id"), meta_source.get("run_id")),
        "repo": first_nonempty_text(source.get("repo"), receipt_source.get("repo"), meta_source.get("repo")),
        "stage": first_nonempty_text(source.get("stage"), receipt_source.get("stage"), meta_source.get("stage")),
        "window_started_at": window_started_at or first_nonempty_text(focus.get("window_started_at")),
        "window_ended_at": window_ended_at or first_nonempty_text(focus.get("window_ended_at")),
        "observed_at": first_nonempty_text(
            source.get("observed_at"),
            source.get("window_ended_at"),
            source.get("window_started_at"),
            focus.get("observed_at"),
            focus.get("window_ended_at"),
            focus.get("window_started_at"),
        ),
        "observation_window": observation_window,
        "final_url": first_nonempty_text(source.get("final_url"), focus.get("final_url")),
        "redirect_chain": unique_text_list(
            (list(source.get("redirect_chain", [])) if isinstance(source.get("redirect_chain"), list) else [])
            + (list(focus.get("redirect_chain", [])) if isinstance(focus.get("redirect_chain"), list) else [])
        ),
        "status_family": first_nonempty_text(source.get("status_family"), focus.get("status_family"), "n/a"),
        "observed_state": first_nonempty_text(source.get("observed_state"), focus.get("observed_state"), "unknown"),
        "verdict": first_nonempty_text(source.get("verdict"), focus.get("verdict"), "unknown").lower(),
        "conflict_reason": first_nonempty_text(source.get("conflict_reason"), receipt_source.get("conflict_reason")),
        "observations": observations,
        "observation_count": max(
            normalize_finish_nonnegative_int(source.get("observation_count")),
            len(observations),
        ),
        "observation_sources": observation_sources,
        "observation_producers": observation_producers,
        "observation_summary": observation_summary,
        "focus_observation": focus_observation,
        "failure_origin": normalize_shared_failure_origin(source.get("failure_origin")) or annotations["failure_origin"],
        "blocking": infer_shared_blocking(
            {
                **source,
                "failure_origin": normalize_shared_failure_origin(source.get("failure_origin")) or annotations["failure_origin"],
                "blocking": source.get("blocking") if isinstance(source.get("blocking"), dict) else annotations["blocking"],
            }
        ),
        "confidence_weight": (
            normalize_shared_confidence_weight_value(source.get("confidence_weight"))
            if normalize_shared_confidence_weight_value(source.get("confidence_weight")) is not None
            else annotations["confidence_weight"]
        ),
        "coverage_key": SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[1],
        "template_id": SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES[1],
        "coverage_families": unique_text_list(list(SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES)),
        "template_families": unique_text_list(list(SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES)),
        "resolution_coverage_aliases": unique_text_list(
            normalize_resolution_alias_list(
                source.get("resolution_coverage_aliases", source.get("resolution_coverage_keys", [])),
                kind="coverage_key",
            )
            + list(SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES)
        ),
        "resolution_template_aliases": unique_text_list(
            normalize_resolution_alias_list(
                source.get("resolution_template_aliases", source.get("resolution_template_ids", [])),
                kind="template_id",
            )
            + list(SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES)
        ),
    }
    receipt_handoff_contract = normalize_receipt_handoff_contract(
        source.get(RECEIPT_HANDOFF_CONTRACT_KIND),
        {**meta_source, **receipt_source, **source},
    )
    if receipt_handoff_contract:
        normalized[RECEIPT_HANDOFF_CONTRACT_KIND] = dict(receipt_handoff_contract)
        for key in RECEIPT_HANDOFF_OPTIONAL_KEYS:
            if key == RECEIPT_HANDOFF_CONTRACT_KIND:
                continue
            value = receipt_handoff_contract.get(key)
            if value in ("", None, [], {}):
                continue
            normalized[key] = value
    normalized["resolution_coverage_keys"] = list(normalized["resolution_coverage_aliases"])
    normalized["resolution_template_ids"] = list(normalized["resolution_template_aliases"])
    shared_observation_envelope_path = first_nonempty_text(
        source.get("shared_observation_envelope_path"),
        receipt_source.get("shared_observation_envelope_path"),
        meta_source.get("shared_observation_envelope_path"),
    )
    if shared_observation_envelope_path:
        normalized["shared_observation_envelope_path"] = shared_observation_envelope_path
    shared_verdict_receipt_path = first_nonempty_text(
        source.get("shared_verdict_receipt_path"),
        receipt_source.get("shared_verdict_receipt_path"),
        meta_source.get("shared_verdict_receipt_path"),
    )
    if shared_verdict_receipt_path:
        normalized["shared_verdict_receipt_path"] = shared_verdict_receipt_path
    if next_stage:
        normalized["next_stage"] = next_stage
        normalized["stage_transition_target"] = next_stage
        normalized["stage_transition_ready"] = stage_transition_ready
    upstream_evidence = source.get("upstream_evidence")
    if not isinstance(upstream_evidence, dict):
        upstream_evidence = receipt_source.get("upstream_evidence")
    if isinstance(upstream_evidence, dict) and upstream_evidence:
        normalized["upstream_evidence"] = dict(upstream_evidence)
    local_verdict = source.get("local_verdict")
    if not isinstance(local_verdict, dict):
        local_verdict = receipt_source.get("local_verdict")
    if isinstance(local_verdict, dict) and local_verdict:
        normalized["local_verdict"] = dict(local_verdict)
    return normalized if (observations or has_summary_value(normalized.get("verdict")) or has_summary_value(normalized.get("final_url"))) else {}


def normalize_shared_verdict_receipt(value: Any, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta_source = dict(meta or {}) if isinstance(meta, dict) else {}
    source = dict(value or {}) if isinstance(value, dict) else {}
    if not source and isinstance(meta_source.get("shared_verdict_receipt"), dict):
        source = dict(meta_source.get("shared_verdict_receipt") or {})
    if not source and isinstance(meta_source.get("shared_observation_envelope"), dict):
        source = dict(meta_source.get("shared_observation_envelope") or {})
    if not source:
        meta_coverage_aliases = normalize_resolution_alias_list(
            meta_source.get("resolution_coverage_aliases", meta_source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        meta_template_aliases = normalize_resolution_alias_list(
            meta_source.get("resolution_template_aliases", meta_source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        meta_has_explicit_shared_family = bool(
            first_nonempty_text(meta_source.get("receipt_kind")) in SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("coverage_key")) in SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("template_id")) in SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES
            or any(alias in SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES for alias in meta_coverage_aliases)
            or any(alias in SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES for alias in meta_template_aliases)
            or str(meta_source.get("fingerprint", "")).strip() in SHARED_VERDICT_RECEIPT_BRIDGE_FINGERPRINTS
        )
        meta_has_inline_shared_fields = bool(
            (isinstance(meta_source.get("observations"), list) and meta_source.get("observations"))
            or (isinstance(meta_source.get("observation_producers"), list) and meta_source.get("observation_producers"))
            or (isinstance(meta_source.get("shared_observation_envelope"), dict) and meta_source.get("shared_observation_envelope"))
            or has_summary_value(meta_source.get("shared_verdict_receipt_path"))
            or has_summary_value(meta_source.get("shared_observation_envelope_path"))
        )
        meta_has_stage_transition = bool(
            has_summary_value(meta_source.get("next_stage"))
            or has_summary_value(meta_source.get("stage_transition_target"))
        )
        meta_has_verdict_core = bool(
            has_summary_value(meta_source.get("verdict"))
            and (
                has_summary_value(meta_source.get("final_url"))
                or (
                    isinstance(meta_source.get("redirect_chain"), list)
                    and bool(meta_source.get("redirect_chain"))
                )
            )
            and has_summary_value(meta_source.get("status_family"))
            and has_summary_value(meta_source.get("observed_state"))
        )
        meta_has_window = bool(
            has_summary_value(meta_source.get("window_started_at"))
            or has_summary_value(meta_source.get("window_ended_at"))
        )
        if not (
            meta_has_explicit_shared_family
            or (
                meta_has_inline_shared_fields
                and meta_has_verdict_core
                and (meta_has_stage_transition or meta_has_window)
            )
        ):
            return {}
        for key in (
            "schema_version",
            "receipt_kind",
            "run_id",
            "repo",
            "stage",
        "window_started_at",
        "window_ended_at",
        "shared_observation_envelope_path",
        "observation_envelope_kind",
        "observation_window",
        "observation_summary",
        "focus_observation",
        "final_url",
        "redirect_chain",
        "status_family",
            "observed_state",
            "verdict",
            "conflict_reason",
            "failure_origin",
            "blocking",
            "confidence_weight",
            "shared_verdict_receipt_path",
            "shared_observation_envelope_path",
            "observation_envelope_kind",
            "observation_window",
            "observation_summary",
            "focus_observation",
            "next_stage",
            "stage_transition_target",
        ):
            if key in meta_source:
                source[key] = meta_source.get(key)
        if isinstance(meta_source.get("observations"), list):
            source["observations"] = list(meta_source.get("observations") or [])
    if not source:
        return {}
    source_upstream_evidence = (
        source.get("upstream_evidence")
        if isinstance(source.get("upstream_evidence"), dict)
        else {}
    )
    shared_observation_envelope = normalize_shared_observation_envelope(
        source.get("shared_observation_envelope") if isinstance(source.get("shared_observation_envelope"), dict) else None,
        fallback_receipt=source,
        meta=meta_source,
    )

    window_started_at = first_nonempty_text(source.get("window_started_at"), meta_source.get("window_started_at"))
    window_ended_at = first_nonempty_text(source.get("window_ended_at"), meta_source.get("window_ended_at"))
    observation_seed = source.get("observations") if isinstance(source.get("observations"), list) else []
    if not observation_seed and isinstance(shared_observation_envelope.get("observations"), list):
        observation_seed = list(shared_observation_envelope.get("observations") or [])
    observations = [
        normalize_shared_verdict_observation(
            item,
            fallback_window_started_at=window_started_at,
            fallback_window_ended_at=window_ended_at,
        )
        for item in observation_seed
    ]
    observations = [item for item in observations if item]
    focus = next(
        (
            item
            for item in observations
            if str(item.get("verdict", "")).strip().lower() == "pass" and has_summary_value(item.get("final_url"))
        ),
        observations[0] if observations else {},
    )
    observation_window = normalize_shared_verdict_window(
        source.get("observation_window", shared_observation_envelope.get("observation_window")),
        fallback_window_started_at=(
            window_started_at
            or first_nonempty_text(shared_observation_envelope.get("window_started_at"))
            or first_nonempty_text(focus.get("window_started_at"))
        ),
        fallback_window_ended_at=(
            window_ended_at
            or first_nonempty_text(shared_observation_envelope.get("window_ended_at"))
            or first_nonempty_text(focus.get("window_ended_at"))
        ),
    )
    focus_observation = normalize_shared_verdict_focus_observation(
        source.get("focus_observation", shared_observation_envelope.get("focus_observation")),
        fallback_focus=focus,
    )
    observation_summary = normalize_shared_verdict_observation_summary(
        source.get("observation_summary", shared_observation_envelope.get("observation_summary")),
        observations,
    )
    annotations = build_shared_verdict_annotation_bundle(
        observations,
        focus=focus_observation,
        local_verdict=source.get("local_verdict")
        if isinstance(source.get("local_verdict"), dict)
        else None,
        existing=source,
    )
    coverage_key = first_nonempty_text(
        source.get("coverage_key"),
        meta_source.get("coverage_key"),
        SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[0],
    )
    template_id = first_nonempty_text(
        source.get("template_id"),
        meta_source.get("template_id"),
        fallback_template_id(coverage_key),
        SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES[0],
    )
    coverage_families = unique_text_list(
        normalize_resolution_alias_list(source.get("coverage_families", []), kind="coverage_key")
        + normalize_resolution_alias_list(meta_source.get("coverage_families", []), kind="coverage_key")
        + list(SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES)
    )
    template_families = unique_text_list(
        normalize_resolution_alias_list(source.get("template_families", []), kind="template_id")
        + normalize_resolution_alias_list(meta_source.get("template_families", []), kind="template_id")
        + list(SHARED_VERDICT_RECEIPT_TEMPLATE_FAMILIES)
    )
    resolution_coverage_aliases = unique_text_list(
        normalize_resolution_alias_list(
            source.get("resolution_coverage_aliases", source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + normalize_resolution_alias_list(
            meta_source.get("resolution_coverage_aliases", meta_source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + coverage_families
    )
    resolution_template_aliases = unique_text_list(
        normalize_resolution_alias_list(
            source.get("resolution_template_aliases", source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + normalize_resolution_alias_list(
            meta_source.get("resolution_template_aliases", meta_source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + template_families
    )
    observation_sources = unique_text_list(item.get("source_name", "") for item in observations)
    observation_producers = unique_text_list(
        (list(source.get("observation_producers", [])) if isinstance(source.get("observation_producers"), list) else [])
        + (list(meta_source.get("observation_producers", [])) if isinstance(meta_source.get("observation_producers"), list) else [])
        + (list(source_upstream_evidence.get("observation_producers", [])) if isinstance(source_upstream_evidence.get("observation_producers"), list) else [])
        + (
            list(shared_observation_envelope.get("observation_producers", []))
            if isinstance(shared_observation_envelope.get("observation_producers"), list)
            else []
        )
        + observation_sources
    )
    next_stage = first_nonempty_text(
        source.get("next_stage"),
        source.get("stage_transition_target"),
        meta_source.get("next_stage"),
        meta_source.get("stage_transition_target"),
        shared_observation_envelope.get("next_stage"),
        shared_observation_envelope.get("stage_transition_target"),
        source_upstream_evidence.get("next_stage") if isinstance(source_upstream_evidence, dict) else "",
    )
    explicit_stage_transition_ready = None
    for candidate in (
        source.get("stage_transition_ready"),
        meta_source.get("stage_transition_ready"),
        shared_observation_envelope.get("stage_transition_ready"),
    ):
        if isinstance(candidate, bool):
            explicit_stage_transition_ready = candidate
            break
    stage_transition_ready = (
        explicit_stage_transition_ready
        if explicit_stage_transition_ready is not None
        else bool(next_stage and first_nonempty_text(source.get("verdict"), focus.get("verdict"), "unknown").lower() == "pass")
    )
    shared_verdict_receipt_path = first_nonempty_text(
        source.get("shared_verdict_receipt_path"),
        meta_source.get("shared_verdict_receipt_path"),
        shared_observation_envelope.get("shared_verdict_receipt_path"),
    )
    shared_observation_envelope_path = first_nonempty_text(
        source.get("shared_observation_envelope_path"),
        meta_source.get("shared_observation_envelope_path"),
        shared_observation_envelope.get("shared_observation_envelope_path"),
        source.get("shared_verdict_receipt_path"),
        meta_source.get("shared_verdict_receipt_path"),
    )
    source_path = first_nonempty_text(
        source.get("source_path"),
        meta_source.get("source_path"),
        shared_verdict_receipt_path,
        shared_observation_envelope_path,
    )
    inferred_source_kind = ""
    if source_path and shared_verdict_receipt_path and source_path == shared_verdict_receipt_path:
        inferred_source_kind = "shared_verdict_receipt"
    elif source_path and shared_observation_envelope_path and source_path == shared_observation_envelope_path:
        inferred_source_kind = "shared_observation_envelope"
    source_kind = first_nonempty_text(
        source.get("source_kind"),
        meta_source.get("source_kind"),
        inferred_source_kind,
    )
    fallback_origin = first_nonempty_text(
        source.get("fallback_origin"),
        meta_source.get("fallback_origin"),
        "shared_observation_envelope"
        if source_kind == "shared_observation_envelope" and not shared_verdict_receipt_path
        else "",
    )
    normalized: Dict[str, Any] = {
        "schema_version": normalize_finish_nonnegative_int(first_nonempty_text(source.get("schema_version"), "1")),
        "receipt_kind": first_nonempty_text(source.get("receipt_kind"), SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[0]),
        "run_id": first_nonempty_text(source.get("run_id"), meta_source.get("run_id")),
        "repo": first_nonempty_text(source.get("repo"), meta_source.get("repo")),
        "stage": first_nonempty_text(source.get("stage"), meta_source.get("stage")),
        "window_started_at": (
            window_started_at
            or first_nonempty_text(shared_observation_envelope.get("window_started_at"))
            or first_nonempty_text(focus.get("window_started_at"))
        ),
        "window_ended_at": (
            window_ended_at
            or first_nonempty_text(shared_observation_envelope.get("window_ended_at"))
            or first_nonempty_text(focus.get("window_ended_at"))
        ),
        "observation_window": observation_window,
        "observation_envelope_kind": first_nonempty_text(
            source.get("observation_envelope_kind"),
            meta_source.get("observation_envelope_kind"),
            shared_observation_envelope.get("envelope_kind"),
            SHARED_VERDICT_RECEIPT_COVERAGE_FAMILIES[1],
        ),
        "final_url": first_nonempty_text(
            source.get("final_url"),
            shared_observation_envelope.get("final_url"),
            focus.get("final_url"),
        ),
        "redirect_chain": unique_text_list(
            list(source.get("redirect_chain", [])) if isinstance(source.get("redirect_chain"), list) else []
            + (
                list(shared_observation_envelope.get("redirect_chain", []))
                if isinstance(shared_observation_envelope.get("redirect_chain"), list)
                else []
            )
            + (list(focus.get("redirect_chain", [])) if isinstance(focus.get("redirect_chain"), list) else [])
        ),
        "status_family": first_nonempty_text(
            source.get("status_family"),
            shared_observation_envelope.get("status_family"),
            focus.get("status_family"),
            "n/a",
        ),
        "observed_state": first_nonempty_text(
            source.get("observed_state"),
            shared_observation_envelope.get("observed_state"),
            focus.get("observed_state"),
            "unknown",
        ),
        "verdict": first_nonempty_text(
            source.get("verdict"),
            shared_observation_envelope.get("verdict"),
            focus.get("verdict"),
            "unknown",
        ).lower(),
        "conflict_reason": first_nonempty_text(
            source.get("conflict_reason"),
            shared_observation_envelope.get("conflict_reason"),
        ),
        "shared_verdict_receipt_path": first_nonempty_text(
            source.get("shared_verdict_receipt_path"),
            meta_source.get("shared_verdict_receipt_path"),
        ),
        "observations": observations,
        "observation_count": len(observations),
        "observation_sources": observation_sources,
        "observation_producers": observation_producers,
        "observation_summary": observation_summary,
        "focus_observation": focus_observation,
        "failure_origin": normalize_shared_failure_origin(source.get("failure_origin")) or annotations["failure_origin"],
        "blocking": infer_shared_blocking(
            {
                **source,
                "failure_origin": normalize_shared_failure_origin(source.get("failure_origin")) or annotations["failure_origin"],
                "blocking": source.get("blocking") if isinstance(source.get("blocking"), dict) else annotations["blocking"],
            }
        ),
        "confidence_weight": (
            normalize_shared_confidence_weight_value(source.get("confidence_weight"))
            if normalize_shared_confidence_weight_value(source.get("confidence_weight")) is not None
            else annotations["confidence_weight"]
        ),
        "canonical_coverage_key": coverage_key,
        "coverage_key": coverage_key,
        "canonical_template_id": template_id,
        "template_id": template_id,
        "coverage_families": coverage_families,
        "template_families": template_families,
        "resolution_coverage_aliases": resolution_coverage_aliases,
        "resolution_coverage_keys": list(resolution_coverage_aliases),
        "resolution_template_aliases": resolution_template_aliases,
        "resolution_template_ids": list(resolution_template_aliases),
        "source_path": source_path,
        "source_kind": source_kind,
        "fallback_origin": fallback_origin,
    }
    receipt_handoff_contract = normalize_receipt_handoff_contract(
        source.get(RECEIPT_HANDOFF_CONTRACT_KIND),
        {**meta_source, **source, **shared_observation_envelope},
    )
    if receipt_handoff_contract:
        normalized[RECEIPT_HANDOFF_CONTRACT_KIND] = dict(receipt_handoff_contract)
        for key in RECEIPT_HANDOFF_OPTIONAL_KEYS:
            if key == RECEIPT_HANDOFF_CONTRACT_KIND:
                continue
            value = receipt_handoff_contract.get(key)
            if value in ("", None, [], {}):
                continue
            normalized[key] = value
    if shared_observation_envelope_path:
        normalized["shared_observation_envelope_path"] = shared_observation_envelope_path
    if shared_observation_envelope:
        normalized["shared_observation_envelope"] = dict(shared_observation_envelope)
    if next_stage:
        normalized["next_stage"] = next_stage
        normalized["stage_transition_target"] = next_stage
        normalized["stage_transition_ready"] = stage_transition_ready
    if isinstance(source.get("upstream_evidence"), dict) and source.get("upstream_evidence"):
        normalized["upstream_evidence"] = dict(source.get("upstream_evidence") or {})
    if isinstance(source.get("local_verdict"), dict) and source.get("local_verdict"):
        normalized["local_verdict"] = dict(source.get("local_verdict") or {})
    return normalized if (observations or has_summary_value(normalized.get("verdict")) or has_summary_value(normalized.get("final_url"))) else {}


def load_json_dict_from_path(path_value: Any) -> Dict[str, Any]:
    path_text = str(path_value or "").strip()
    if not path_text:
        return {}
    try:
        path = Path(path_text).expanduser()
    except Exception:
        return {}
    if not path.exists() or not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return dict(payload) if isinstance(payload, dict) else {}


def normalize_entity_external_ids(value: Any) -> List[Dict[str, str]]:
    entries: List[Any] = []
    if isinstance(value, dict):
        if any(key in value for key in ("kind", "value", "external_id", "id")):
            entries = [dict(value)]
        else:
            entries = [
                {"kind": str(key or "").strip(), "value": nested}
                for key, nested in value.items()
            ]
    elif isinstance(value, (list, tuple, set)):
        entries = list(value)
    elif has_summary_value(value):
        entries = [{"kind": "external_id", "value": value}]

    normalized: List[Dict[str, str]] = []
    seen = set()
    for entry in entries:
        if isinstance(entry, dict):
            kind = first_nonempty_text(
                entry.get("kind"),
                entry.get("type"),
                entry.get("name"),
                entry.get("key"),
                "external_id",
            )
            raw_value = entry.get("value")
            if raw_value in ("", None, [], {}):
                raw_value = first_nonempty_text(
                    entry.get("external_id"),
                    entry.get("id"),
                    entry.get("path"),
                )
        else:
            kind = "external_id"
            raw_value = entry

        if isinstance(raw_value, (list, tuple, set)):
            nested_values = list(raw_value)
        else:
            nested_values = [raw_value]

        for nested_value in nested_values:
            normalized_value = first_nonempty_text(nested_value)
            if not kind or not normalized_value:
                continue
            dedupe_key = f"{kind}:{normalized_value}"
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            normalized.append({"kind": kind, "value": normalized_value})
    return normalized


def first_entity_external_id(external_ids: Any) -> str:
    entries = external_ids if isinstance(external_ids, list) else []
    for preferred_kind in ("run_id", "repo", "external_id"):
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if first_nonempty_text(entry.get("kind")) != preferred_kind:
                continue
            value = first_nonempty_text(entry.get("value"))
            if value:
                return value
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        value = first_nonempty_text(entry.get("value"))
        if value:
            return value
    return ""


def normalize_entity_identity_contract(value: Any, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta_source = dict(meta or {}) if isinstance(meta, dict) else {}
    source = dict(value or {}) if isinstance(value, dict) else {}
    nested_contract = (
        source.get("entity_identity_contract")
        if isinstance(source.get("entity_identity_contract"), dict)
        else {}
    )
    nested_identity = (
        source.get("entity_identity")
        if isinstance(source.get("entity_identity"), dict)
        else {}
    )
    lineage = source.get("lineage") if isinstance(source.get("lineage"), dict) else {}
    meta_nested_contract = (
        meta_source.get("entity_identity_contract")
        if isinstance(meta_source.get("entity_identity_contract"), dict)
        else {}
    )
    meta_nested_identity = (
        meta_source.get("entity_identity")
        if isinstance(meta_source.get("entity_identity"), dict)
        else {}
    )
    meta_lineage = meta_source.get("lineage") if isinstance(meta_source.get("lineage"), dict) else {}
    source_entity_coverage_aliases = [
        alias
        for alias in (
            normalize_resolution_alias_list(source.get("coverage_families", []), kind="coverage_key")
            + normalize_resolution_alias_list(
                source.get("resolution_coverage_aliases", source.get("resolution_coverage_keys", [])),
                kind="coverage_key",
            )
            + normalize_resolution_alias_list(meta_source.get("coverage_families", []), kind="coverage_key")
            + normalize_resolution_alias_list(
                meta_source.get(
                    "resolution_coverage_aliases",
                    meta_source.get("resolution_coverage_keys", []),
                ),
                kind="coverage_key",
            )
        )
        if alias in ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES
    ]
    source_entity_template_aliases = [
        alias
        for alias in (
            normalize_resolution_alias_list(source.get("template_families", []), kind="template_id")
            + normalize_resolution_alias_list(
                source.get("resolution_template_aliases", source.get("resolution_template_ids", [])),
                kind="template_id",
            )
            + normalize_resolution_alias_list(meta_source.get("template_families", []), kind="template_id")
            + normalize_resolution_alias_list(
                meta_source.get(
                    "resolution_template_aliases",
                    meta_source.get("resolution_template_ids", []),
                ),
                kind="template_id",
            )
        )
        if alias in ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES
    ]

    external_ids = normalize_entity_external_ids(
        [
            *(nested_contract.get("external_ids", []) if isinstance(nested_contract.get("external_ids"), list) else [nested_contract.get("external_ids")] if nested_contract.get("external_ids") else []),
            (
                {"kind": "external_id", "value": nested_contract.get("external_id")}
                if has_summary_value(nested_contract.get("external_id"))
                else None
            ),
            *(nested_identity.get("external_ids", []) if isinstance(nested_identity.get("external_ids"), list) else [nested_identity.get("external_ids")] if nested_identity.get("external_ids") else []),
            (
                {"kind": "external_id", "value": nested_identity.get("external_id")}
                if has_summary_value(nested_identity.get("external_id"))
                else None
            ),
            *(source.get("external_ids", []) if isinstance(source.get("external_ids"), list) else [source.get("external_ids")] if source.get("external_ids") else []),
            (
                {"kind": "external_id", "value": source.get("external_id")}
                if has_summary_value(source.get("external_id"))
                else None
            ),
            *(lineage.get("external_ids", []) if isinstance(lineage.get("external_ids"), list) else [lineage.get("external_ids")] if lineage.get("external_ids") else []),
            (
                {"kind": "external_id", "value": lineage.get("external_id")}
                if has_summary_value(lineage.get("external_id"))
                else None
            ),
            *(meta_nested_contract.get("external_ids", []) if isinstance(meta_nested_contract.get("external_ids"), list) else [meta_nested_contract.get("external_ids")] if meta_nested_contract.get("external_ids") else []),
            (
                {"kind": "external_id", "value": meta_nested_contract.get("external_id")}
                if has_summary_value(meta_nested_contract.get("external_id"))
                else None
            ),
            *(meta_nested_identity.get("external_ids", []) if isinstance(meta_nested_identity.get("external_ids"), list) else [meta_nested_identity.get("external_ids")] if meta_nested_identity.get("external_ids") else []),
            (
                {"kind": "external_id", "value": meta_nested_identity.get("external_id")}
                if has_summary_value(meta_nested_identity.get("external_id"))
                else None
            ),
            *(meta_source.get("external_ids", []) if isinstance(meta_source.get("external_ids"), list) else [meta_source.get("external_ids")] if meta_source.get("external_ids") else []),
            (
                {"kind": "external_id", "value": meta_source.get("external_id")}
                if has_summary_value(meta_source.get("external_id"))
                else None
            ),
            *(meta_lineage.get("external_ids", []) if isinstance(meta_lineage.get("external_ids"), list) else [meta_lineage.get("external_ids")] if meta_lineage.get("external_ids") else []),
            (
                {"kind": "external_id", "value": meta_lineage.get("external_id")}
                if has_summary_value(meta_lineage.get("external_id"))
                else None
            ),
        ]
    )
    coverage_families = unique_text_list(
        normalize_resolution_alias_list(nested_contract.get("coverage_families", []), kind="coverage_key")
        + normalize_resolution_alias_list(nested_identity.get("coverage_families", []), kind="coverage_key")
        + normalize_resolution_alias_list(meta_nested_contract.get("coverage_families", []), kind="coverage_key")
        + normalize_resolution_alias_list(meta_nested_identity.get("coverage_families", []), kind="coverage_key")
        + source_entity_coverage_aliases
        + list(ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES)
    )
    template_families = unique_text_list(
        normalize_resolution_alias_list(nested_contract.get("template_families", []), kind="template_id")
        + normalize_resolution_alias_list(nested_identity.get("template_families", []), kind="template_id")
        + normalize_resolution_alias_list(meta_nested_contract.get("template_families", []), kind="template_id")
        + normalize_resolution_alias_list(meta_nested_identity.get("template_families", []), kind="template_id")
        + source_entity_template_aliases
        + list(ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES)
    )
    resolution_coverage_aliases = unique_text_list(
        normalize_resolution_alias_list(
            nested_contract.get("resolution_coverage_aliases", nested_contract.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + normalize_resolution_alias_list(
            nested_identity.get("resolution_coverage_aliases", nested_identity.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + normalize_resolution_alias_list(
            meta_nested_contract.get(
                "resolution_coverage_aliases",
                meta_nested_contract.get("resolution_coverage_keys", []),
            ),
            kind="coverage_key",
        )
        + normalize_resolution_alias_list(
            meta_nested_identity.get(
                "resolution_coverage_aliases",
                meta_nested_identity.get("resolution_coverage_keys", []),
            ),
            kind="coverage_key",
        )
        + source_entity_coverage_aliases
        + coverage_families
    )
    resolution_template_aliases = unique_text_list(
        normalize_resolution_alias_list(
            nested_contract.get("resolution_template_aliases", nested_contract.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + normalize_resolution_alias_list(
            nested_identity.get("resolution_template_aliases", nested_identity.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + normalize_resolution_alias_list(
            meta_nested_contract.get(
                "resolution_template_aliases",
                meta_nested_contract.get("resolution_template_ids", []),
            ),
            kind="template_id",
        )
        + normalize_resolution_alias_list(
            meta_nested_identity.get(
                "resolution_template_aliases",
                meta_nested_identity.get("resolution_template_ids", []),
            ),
            kind="template_id",
        )
        + source_entity_template_aliases
        + template_families
    )

    normalized: Dict[str, Any] = {
        "contract_kind": ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES[0],
        "canonical_coverage_key": ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES[0],
        "coverage_key": ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES[0],
        "canonical_template_id": ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES[0],
        "template_id": ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES[0],
        "coverage_families": coverage_families,
        "template_families": template_families,
        "resolution_coverage_aliases": resolution_coverage_aliases,
        "resolution_coverage_keys": list(resolution_coverage_aliases),
        "resolution_template_aliases": resolution_template_aliases,
        "resolution_template_ids": list(resolution_template_aliases),
        "entity_id": first_nonempty_text(
            nested_contract.get("entity_id"),
            nested_identity.get("entity_id"),
            source.get("entity_id"),
            lineage.get("entity_id"),
            meta_nested_contract.get("entity_id"),
            meta_nested_identity.get("entity_id"),
            meta_source.get("entity_id"),
            meta_lineage.get("entity_id"),
        ),
        "entity_kind": first_nonempty_text(
            nested_contract.get("entity_kind"),
            nested_identity.get("entity_kind"),
            source.get("entity_kind"),
            lineage.get("entity_kind"),
            meta_nested_contract.get("entity_kind"),
            meta_nested_identity.get("entity_kind"),
            meta_source.get("entity_kind"),
            meta_lineage.get("entity_kind"),
        ),
        "external_ids": external_ids,
        "external_id": first_entity_external_id(external_ids),
        "upstream_receipt_path": first_nonempty_text(
            nested_contract.get("upstream_receipt_path"),
            nested_identity.get("upstream_receipt_path"),
            source.get("upstream_receipt_path"),
            lineage.get("upstream_receipt_path"),
            lineage.get("parent_receipt_path"),
            source.get("lineage_parent_receipt_path"),
            meta_nested_contract.get("upstream_receipt_path"),
            meta_nested_identity.get("upstream_receipt_path"),
            meta_source.get("upstream_receipt_path"),
            meta_lineage.get("upstream_receipt_path"),
            meta_lineage.get("parent_receipt_path"),
            meta_source.get("lineage_parent_receipt_path"),
            source.get("stage_receipt_path"),
            source.get("source_path"),
            meta_source.get("stage_receipt_path"),
            meta_source.get("source_path"),
        ),
        "completion_token": first_nonempty_text(
            nested_contract.get("completion_token"),
            nested_identity.get("completion_token"),
            source.get("completion_token"),
            lineage.get("completion_token"),
            meta_nested_contract.get("completion_token"),
            meta_nested_identity.get("completion_token"),
            meta_source.get("completion_token"),
            meta_lineage.get("completion_token"),
        ),
    }
    if not any(
        has_summary_value(normalized.get(key))
        for key in ("entity_id", "entity_kind", "external_id", "upstream_receipt_path", "completion_token")
    ) and not normalized.get("external_ids"):
        return {}
    return {
        key: value
        for key, value in normalized.items()
        if value not in ("", None, [], {})
    }


def normalize_stage_receipt(value: Any, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta_source = dict(meta or {}) if isinstance(meta, dict) else {}
    source = dict(value or {}) if isinstance(value, dict) else {}
    if not source and isinstance(meta_source.get("stage_receipt"), dict):
        source = dict(meta_source.get("stage_receipt") or {})
    stage_receipt_path_hint = first_nonempty_text(meta_source.get("stage_receipt_path"))
    if not stage_receipt_path_hint and first_nonempty_text(meta_source.get("source_kind")) == "stage_receipt":
        stage_receipt_path_hint = first_nonempty_text(meta_source.get("source_path"))
    file_source = load_json_dict_from_path(stage_receipt_path_hint)
    if file_source:
        file_source.update(source)
        source = file_source
    if not source:
        meta_coverage_aliases = normalize_resolution_alias_list(
            meta_source.get("resolution_coverage_aliases", meta_source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        meta_template_aliases = normalize_resolution_alias_list(
            meta_source.get("resolution_template_aliases", meta_source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        meta_has_explicit_stage_receipt_family = bool(
            first_nonempty_text(meta_source.get("receipt_kind")) in STAGE_RECEIPT_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("snapshot_kind")) in STAGE_RECEIPT_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("coverage_key")) in STAGE_RECEIPT_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("template_id")) in STAGE_RECEIPT_TEMPLATE_FAMILIES
            or any(alias in STAGE_RECEIPT_COVERAGE_FAMILIES for alias in meta_coverage_aliases)
            or any(alias in STAGE_RECEIPT_TEMPLATE_FAMILIES for alias in meta_template_aliases)
        )
        meta_has_inline_stage_receipt_fields = bool(
            has_summary_value(meta_source.get("stage_receipt_path"))
            or has_summary_value(meta_source.get("confirmed_artifact_path"))
            or has_summary_value(meta_source.get("downstream_conclusion_field"))
            or isinstance(meta_source.get("confirmed_pass_object"), dict)
            or isinstance(meta_source.get("evidence_path_summary"), dict)
            or isinstance(meta_source.get("deterministic_override"), dict)
            or (isinstance(meta_source.get("consumed_inputs"), list) and meta_source.get("consumed_inputs"))
        )
        if not (meta_has_explicit_stage_receipt_family or meta_has_inline_stage_receipt_fields):
            return {}
        for key in (
            *STAGE_RECEIPT_OPTIONAL_KEYS,
            "canonical_coverage_key",
            "canonical_template_id",
            "coverage_key",
            "template_id",
            "coverage_families",
            "template_families",
            "resolution_coverage_aliases",
            "resolution_coverage_keys",
            "resolution_template_aliases",
            "resolution_template_ids",
            "completion_token",
            "previous_completion_token",
            "stage_runtime_contract",
        ):
            if key in meta_source:
                source[key] = meta_source.get(key)
    if not source:
        return {}

    coverage_key = first_nonempty_text(
        source.get("canonical_coverage_key"),
        source.get("coverage_key"),
        meta_source.get("canonical_coverage_key"),
        meta_source.get("coverage_key"),
        STAGE_RECEIPT_COVERAGE_FAMILIES[0],
    )
    template_id = first_nonempty_text(
        source.get("canonical_template_id"),
        source.get("template_id"),
        meta_source.get("canonical_template_id"),
        meta_source.get("template_id"),
        fallback_template_id(coverage_key),
        STAGE_RECEIPT_TEMPLATE_FAMILIES[0],
    )
    coverage_families = unique_text_list(
        normalize_resolution_alias_list(source.get("coverage_families", []), kind="coverage_key")
        + normalize_resolution_alias_list(meta_source.get("coverage_families", []), kind="coverage_key")
        + list(STAGE_RECEIPT_COVERAGE_FAMILIES)
    )
    template_families = unique_text_list(
        normalize_resolution_alias_list(source.get("template_families", []), kind="template_id")
        + normalize_resolution_alias_list(meta_source.get("template_families", []), kind="template_id")
        + list(STAGE_RECEIPT_TEMPLATE_FAMILIES)
    )
    resolution_coverage_aliases = unique_text_list(
        normalize_resolution_alias_list(
            source.get("resolution_coverage_aliases", source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + normalize_resolution_alias_list(
            meta_source.get("resolution_coverage_aliases", meta_source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + coverage_families
    )
    resolution_template_aliases = unique_text_list(
        normalize_resolution_alias_list(
            source.get("resolution_template_aliases", source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + normalize_resolution_alias_list(
            meta_source.get("resolution_template_aliases", meta_source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + template_families
    )
    stage_runtime_contract = normalize_finish_stage_runtime_contract(source)
    if not stage_runtime_contract:
        stage_runtime_contract = normalize_finish_stage_runtime_contract(meta_source)
    completion_token = first_nonempty_text(
        source.get("completion_token"),
        stage_runtime_contract.get("completion_token") if isinstance(stage_runtime_contract, dict) else "",
        meta_source.get("completion_token"),
    )
    previous_completion_token = first_nonempty_text(
        source.get("previous_completion_token"),
        meta_source.get("previous_completion_token"),
        stage_runtime_contract.get("previous_completion_token") if isinstance(stage_runtime_contract, dict) else "",
    )
    stage_receipt_path = first_nonempty_text(
        source.get("stage_receipt_path"),
        meta_source.get("stage_receipt_path"),
        source.get("source_path"),
    )
    source_path = first_nonempty_text(
        source.get("source_path"),
        meta_source.get("source_path"),
        stage_receipt_path,
    )
    source_kind = first_nonempty_text(
        source.get("source_kind"),
        meta_source.get("source_kind"),
        "stage_receipt" if source_path else "",
    )
    fallback_origin = first_nonempty_text(
        source.get("fallback_origin"),
        meta_source.get("fallback_origin"),
        "stage_receipt" if source_kind == "stage_receipt" else "",
    )
    next_stage = first_nonempty_text(
        source.get("next_stage"),
        source.get("stage_transition_target"),
        meta_source.get("next_stage"),
        meta_source.get("stage_transition_target"),
    )
    explicit_stage_transition_ready = None
    for candidate in (
        source.get("stage_transition_ready"),
        meta_source.get("stage_transition_ready"),
    ):
        if isinstance(candidate, bool):
            explicit_stage_transition_ready = candidate
            break
    stage_transition_ready = explicit_stage_transition_ready if explicit_stage_transition_ready is not None else bool(next_stage)
    schedulable_contract = normalize_schedulable_contract(source.get("schedulable_contract"), {**meta_source, **source})
    confirmed_pass_object = source.get("confirmed_pass_object") if isinstance(source.get("confirmed_pass_object"), dict) else {}
    if not confirmed_pass_object and isinstance(meta_source.get("confirmed_pass_object"), dict):
        confirmed_pass_object = dict(meta_source.get("confirmed_pass_object") or {})
    deterministic_override = source.get("deterministic_override") if isinstance(source.get("deterministic_override"), dict) else {}
    if not deterministic_override and isinstance(meta_source.get("deterministic_override"), dict):
        deterministic_override = dict(meta_source.get("deterministic_override") or {})
    consumed_inputs = [
        dict(item)
        for item in (
            source.get("consumed_inputs")
            if isinstance(source.get("consumed_inputs"), list)
            else meta_source.get("consumed_inputs")
            if isinstance(meta_source.get("consumed_inputs"), list)
            else []
        )
        if isinstance(item, dict)
    ]
    consumed_input = source.get("consumed_input") if isinstance(source.get("consumed_input"), dict) else {}
    if not consumed_input and len(consumed_inputs) == 1:
        consumed_input = dict(consumed_inputs[0])
    evidence_path_summary = source.get("evidence_path_summary") if isinstance(source.get("evidence_path_summary"), dict) else {}
    if not evidence_path_summary and isinstance(meta_source.get("evidence_path_summary"), dict):
        evidence_path_summary = dict(meta_source.get("evidence_path_summary") or {})
    evidence_paths = unique_text_list(
        (list(source.get("evidence_paths", [])) if isinstance(source.get("evidence_paths"), list) else [])
        + (
            list(meta_source.get("evidence_paths", []))
            if isinstance(meta_source.get("evidence_paths"), list)
            else []
        )
    )
    if not evidence_path_summary:
        evidence_path_summary = {
            "count": len(evidence_paths),
            "paths": evidence_paths,
            "primary_path": evidence_paths[0] if evidence_paths else first_nonempty_text(source.get("confirmed_artifact_path")),
        }
    lineage = source.get("lineage") if isinstance(source.get("lineage"), dict) else {}
    if not lineage and isinstance(meta_source.get("lineage"), dict):
        lineage = dict(meta_source.get("lineage") or {})
    lineage_mode = first_nonempty_text(
        source.get("lineage_mode"),
        meta_source.get("lineage_mode"),
        lineage.get("mode") if isinstance(lineage, dict) else "",
    )
    lineage_parent_stage = first_nonempty_text(
        source.get("lineage_parent_stage"),
        meta_source.get("lineage_parent_stage"),
        lineage.get("parent_stage") if isinstance(lineage, dict) else "",
    )
    lineage_parent_receipt_path = first_nonempty_text(
        source.get("lineage_parent_receipt_path"),
        meta_source.get("lineage_parent_receipt_path"),
        lineage.get("parent_receipt_path") if isinstance(lineage, dict) else "",
    )
    lineage_parent_completion_token = first_nonempty_text(
        source.get("lineage_parent_completion_token"),
        meta_source.get("lineage_parent_completion_token"),
        lineage.get("parent_completion_token") if isinstance(lineage, dict) else "",
    )
    entity_identity_contract = normalize_entity_identity_contract(source, meta_source)
    receipt_handoff_contract = normalize_receipt_handoff_contract(
        source.get(RECEIPT_HANDOFF_CONTRACT_KIND),
        {**meta_source, **source},
    )
    normalized: Dict[str, Any] = {
        "schema_version": normalize_finish_nonnegative_int(first_nonempty_text(source.get("schema_version"), "1")),
        "receipt_kind": first_nonempty_text(source.get("receipt_kind"), STAGE_RECEIPT_COVERAGE_FAMILIES[0]),
        "snapshot_kind": first_nonempty_text(source.get("snapshot_kind"), STAGE_RECEIPT_COVERAGE_FAMILIES[0]),
        "run_id": first_nonempty_text(source.get("run_id"), meta_source.get("run_id")),
        "repo": first_nonempty_text(source.get("repo"), meta_source.get("repo")),
        "stage": first_nonempty_text(source.get("stage"), meta_source.get("stage")),
        "next_stage": next_stage,
        "stage_transition_target": next_stage,
        "stage_transition_ready": stage_transition_ready,
        "confirmed_artifact_name": first_nonempty_text(
            source.get("confirmed_artifact_name"),
            meta_source.get("confirmed_artifact_name"),
        ),
        "confirmed_artifact_path": first_nonempty_text(
            source.get("confirmed_artifact_path"),
            meta_source.get("confirmed_artifact_path"),
        ),
        "confirmed_artifact_kind": first_nonempty_text(
            source.get("confirmed_artifact_kind"),
            meta_source.get("confirmed_artifact_kind"),
        ),
        "confirmed_pass_object": dict(confirmed_pass_object) if confirmed_pass_object else {},
        "consumed_inputs": consumed_inputs,
        "consumed_input": dict(consumed_input) if consumed_input else {},
        "evidence_path_summary": dict(evidence_path_summary) if evidence_path_summary else {},
        "evidence_paths": list(evidence_path_summary.get("paths", evidence_paths)) if isinstance(evidence_path_summary, dict) else evidence_paths,
        "deterministic_override": dict(deterministic_override) if deterministic_override else {},
        "canonical_coverage_key": coverage_key,
        "coverage_key": coverage_key,
        "canonical_template_id": template_id,
        "template_id": template_id,
        "coverage_families": coverage_families,
        "template_families": template_families,
        "resolution_coverage_aliases": resolution_coverage_aliases,
        "resolution_coverage_keys": list(resolution_coverage_aliases),
        "resolution_template_aliases": resolution_template_aliases,
        "resolution_template_ids": list(resolution_template_aliases),
        "stage_receipt_path": stage_receipt_path,
        "source_path": source_path,
        "source_kind": source_kind,
        "fallback_origin": fallback_origin,
    }
    if receipt_handoff_contract:
        normalized[RECEIPT_HANDOFF_CONTRACT_KIND] = dict(receipt_handoff_contract)
        for key in RECEIPT_HANDOFF_OPTIONAL_KEYS:
            if key == RECEIPT_HANDOFF_CONTRACT_KIND:
                continue
            value = receipt_handoff_contract.get(key)
            if value in ("", None, [], {}):
                continue
            normalized[key] = value
    if schedulable_contract:
        normalized["schedulable_contract"] = dict(schedulable_contract)
        normalized["coverage_families"] = unique_text_list(
            list(normalized.get("coverage_families", [])) + [SCHEDULABLE_CONTRACT_KIND]
        )
        normalized["template_families"] = unique_text_list(
            list(normalized.get("template_families", [])) + list(SCHEDULABLE_CONTRACT_TEMPLATE_FAMILIES)
        )
        normalized["resolution_coverage_aliases"] = unique_text_list(
            list(normalized.get("resolution_coverage_aliases", [])) + [SCHEDULABLE_CONTRACT_KIND]
        )
        normalized["resolution_coverage_keys"] = list(normalized["resolution_coverage_aliases"])
        normalized["resolution_template_aliases"] = unique_text_list(
            list(normalized.get("resolution_template_aliases", [])) + list(SCHEDULABLE_CONTRACT_TEMPLATE_FAMILIES)
        )
        normalized["resolution_template_ids"] = list(normalized["resolution_template_aliases"])
        for key in STAGE_OUTPUT_SCHEDULABLE_TOP_LEVEL_KEYS:
            if key in schedulable_contract:
                normalized[key] = schedulable_contract.get(key)
    if lineage:
        normalized["lineage"] = dict(lineage)
    if lineage_mode:
        normalized["lineage_mode"] = lineage_mode
    if lineage_parent_stage:
        normalized["lineage_parent_stage"] = lineage_parent_stage
    if lineage_parent_receipt_path:
        normalized["lineage_parent_receipt_path"] = lineage_parent_receipt_path
    if lineage_parent_completion_token:
        normalized["lineage_parent_completion_token"] = lineage_parent_completion_token
    confirmed_artifact_payload = source.get("confirmed_artifact_payload")
    if confirmed_artifact_payload in ("", None, [], {}):
        confirmed_artifact_payload = meta_source.get("confirmed_artifact_payload")
    if confirmed_artifact_payload not in ("", None, [], {}):
        normalized["confirmed_artifact_payload"] = confirmed_artifact_payload
    if stage_runtime_contract:
        normalized["stage_runtime_contract"] = dict(stage_runtime_contract)
    if completion_token:
        normalized["completion_token"] = completion_token
    if previous_completion_token:
        normalized["previous_completion_token"] = previous_completion_token
    if entity_identity_contract:
        normalized["entity_identity_contract"] = dict(entity_identity_contract)
        normalized["entity_identity"] = dict(entity_identity_contract)
        for key in (
            "entity_id",
            "entity_kind",
            "external_id",
            "external_ids",
            "upstream_receipt_path",
            "completion_token",
        ):
            value = entity_identity_contract.get(key)
            if value in ("", None, [], {}):
                continue
            normalized[key] = value
        normalized["coverage_families"] = unique_text_list(
            list(normalized.get("coverage_families", []))
            + list(ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES)
        )
        normalized["template_families"] = unique_text_list(
            list(normalized.get("template_families", []))
            + list(ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES)
        )
        normalized["resolution_coverage_aliases"] = unique_text_list(
            list(normalized.get("resolution_coverage_aliases", []))
            + list(ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES)
        )
        normalized["resolution_coverage_keys"] = list(normalized["resolution_coverage_aliases"])
        normalized["resolution_template_aliases"] = unique_text_list(
            list(normalized.get("resolution_template_aliases", []))
            + list(ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES)
        )
        normalized["resolution_template_ids"] = list(normalized["resolution_template_aliases"])
        if isinstance(normalized.get("lineage"), dict):
            normalized_lineage = dict(normalized.get("lineage") or {})
            normalized_lineage["entity_identity_contract"] = dict(entity_identity_contract)
            normalized_lineage["entity_identity"] = dict(entity_identity_contract)
            for key in (
                "entity_id",
                "entity_kind",
                "external_id",
                "external_ids",
                "completion_token",
            ):
                value = entity_identity_contract.get(key)
                if value in ("", None, [], {}):
                    continue
                normalized_lineage[key] = value
            normalized_lineage["upstream_receipt_path"] = first_nonempty_text(
                entity_identity_contract.get("upstream_receipt_path"),
                normalized_lineage.get("upstream_receipt_path"),
                normalized_lineage.get("parent_receipt_path"),
                normalized_lineage.get("receipt_path"),
            )
            normalized["lineage"] = normalized_lineage
    conclusion_field = first_nonempty_text(
        source.get("downstream_conclusion_field"),
        source.get("next_stage_conclusion_field"),
        meta_source.get("downstream_conclusion_field"),
        meta_source.get("next_stage_conclusion_field"),
    )
    if conclusion_field:
        normalized["downstream_conclusion_field"] = conclusion_field
        normalized["next_stage_conclusion_field"] = conclusion_field
        conclusion_value = source.get(conclusion_field, meta_source.get(conclusion_field))
        if conclusion_value not in ("", None, [], {}):
            normalized[conclusion_field] = conclusion_value
    has_stage_receipt_signal = bool(
        normalized.get("confirmed_artifact_path")
        or normalized.get("stage_receipt_path")
        or normalized.get("confirmed_pass_object")
        or normalized.get("consumed_inputs")
        or normalized.get("evidence_path_summary")
    )
    return normalized if has_stage_receipt_signal else {}


def normalize_failure_receipt(value: Any, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta_source = dict(meta or {}) if isinstance(meta, dict) else {}
    source = dict(value or {}) if isinstance(value, dict) else {}
    if not source and isinstance(meta_source.get("failure_receipt"), dict):
        source = dict(meta_source.get("failure_receipt") or {})
    failure_receipt_path_hint = first_nonempty_text(meta_source.get("failure_receipt_path"))
    if not failure_receipt_path_hint and first_nonempty_text(meta_source.get("source_kind")) == "failure_receipt":
        failure_receipt_path_hint = first_nonempty_text(meta_source.get("source_path"))
    file_source = load_json_dict_from_path(failure_receipt_path_hint)
    if file_source:
        merged_file_source = dict(file_source)
        merged_file_source.update(source)
        source = merged_file_source
    if not source:
        meta_coverage_aliases = normalize_resolution_alias_list(
            meta_source.get("resolution_coverage_aliases", meta_source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        meta_template_aliases = normalize_resolution_alias_list(
            meta_source.get("resolution_template_aliases", meta_source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        meta_has_explicit_failure_family = bool(
            first_nonempty_text(meta_source.get("receipt_kind")) in FAILURE_RECEIPT_RESOLUTION_COVERAGE_ALIASES
            or first_nonempty_text(meta_source.get("snapshot_kind")) in FAILURE_RECEIPT_RESOLUTION_COVERAGE_ALIASES
            or first_nonempty_text(meta_source.get("coverage_key")) in FAILURE_RECEIPT_RESOLUTION_COVERAGE_ALIASES
            or first_nonempty_text(meta_source.get("template_id")) in FAILURE_RECEIPT_RESOLUTION_TEMPLATE_ALIASES
            or any(alias in FAILURE_RECEIPT_RESOLUTION_COVERAGE_ALIASES for alias in meta_coverage_aliases)
            or any(alias in FAILURE_RECEIPT_RESOLUTION_TEMPLATE_ALIASES for alias in meta_template_aliases)
        )
        meta_has_inline_failure_fields = bool(
            has_summary_value(meta_source.get("failure_reason"))
            or has_summary_value(meta_source.get("critical_artifact_path"))
            or has_summary_value(meta_source.get("failure_receipt_path"))
            or has_summary_value(meta_source.get("watchdog_repair_policy"))
            or has_summary_value(meta_source.get("next_action"))
        )
        if not (meta_has_explicit_failure_family or meta_has_inline_failure_fields):
            return {}
        for key in FAILURE_RECEIPT_OPTIONAL_KEYS:
            if key in meta_source:
                source[key] = meta_source.get(key)
    if not source:
        return {}
    watchdog_receipt_contract = (
        dict(source.get("watchdog_receipt_contract") or {})
        if isinstance(source.get("watchdog_receipt_contract"), dict)
        else {}
    )
    coverage_key = first_nonempty_text(
        source.get("coverage_key"),
        source.get("canonical_coverage_key"),
        FAILURE_RECEIPT_COVERAGE_FAMILIES[0],
    )
    template_id = first_nonempty_text(
        source.get("template_id"),
        source.get("canonical_template_id"),
        FAILURE_RECEIPT_TEMPLATE_FAMILIES[0],
    )
    coverage_families = unique_text_list(
        normalize_resolution_alias_list(source.get("coverage_families", []), kind="coverage_key")
        + [coverage_key]
        + list(FAILURE_RECEIPT_COVERAGE_FAMILIES)
    )
    template_families = unique_text_list(
        normalize_resolution_alias_list(source.get("template_families", []), kind="template_id")
        + [template_id]
        + list(FAILURE_RECEIPT_TEMPLATE_FAMILIES)
    )
    resolution_coverage_aliases = unique_text_list(
        normalize_resolution_alias_list(
            source.get("resolution_coverage_aliases", source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + coverage_families
    )
    resolution_template_aliases = unique_text_list(
        normalize_resolution_alias_list(
            source.get("resolution_template_aliases", source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + template_families
    )
    stage_runtime_contract = normalize_finish_stage_runtime_contract(source)
    if not stage_runtime_contract:
        stage_runtime_contract = normalize_finish_stage_runtime_contract(watchdog_receipt_contract)
    if not stage_runtime_contract:
        stage_runtime_contract = normalize_finish_stage_runtime_contract(meta_source)
    failure_receipt_path = first_nonempty_text(
        source.get("failure_receipt_path"),
        watchdog_receipt_contract.get("failure_receipt_path"),
        meta_source.get("failure_receipt_path"),
        failure_receipt_path_hint,
    )
    source_path = first_nonempty_text(
        source.get("source_path"),
        failure_receipt_path,
    )
    source_kind = first_nonempty_text(
        source.get("source_kind"),
        "failure_receipt" if source_path else "",
    )
    fallback_origin = first_nonempty_text(
        source.get("fallback_origin"),
        meta_source.get("fallback_origin"),
        watchdog_receipt_contract.get("stage"),
        source.get("stage"),
        meta_source.get("stage"),
    )
    evidence_path_summary = (
        dict(source.get("evidence_path_summary") or {})
        if isinstance(source.get("evidence_path_summary"), dict)
        else {}
    )
    artifact_paths = dict(source.get("artifact_paths") or {}) if isinstance(source.get("artifact_paths"), dict) else {}
    artifact_sources = (
        dict(source.get("artifact_sources") or {})
        if isinstance(source.get("artifact_sources"), dict)
        else dict(meta_source.get("artifact_sources") or {})
        if isinstance(meta_source.get("artifact_sources"), dict)
        else {}
    )
    canonical_artifact_sources = (
        dict(source.get("canonical_artifact_sources") or {})
        if isinstance(source.get("canonical_artifact_sources"), dict)
        else dict(meta_source.get("canonical_artifact_sources") or {})
        if isinstance(meta_source.get("canonical_artifact_sources"), dict)
        else {}
    )
    wake_contract = dict(source.get("wake_contract") or {}) if isinstance(source.get("wake_contract"), dict) else {}
    source_payload = (
        dict(source.get("source_payload") or {})
        if isinstance(source.get("source_payload"), dict)
        else dict(meta_source.get("source_payload") or {})
        if isinstance(meta_source.get("source_payload"), dict)
        else {}
    )
    lineage = source.get("lineage") if isinstance(source.get("lineage"), dict) else {}
    if not lineage and isinstance(meta_source.get("lineage"), dict):
        lineage = dict(meta_source.get("lineage") or {})
    lineage_mode = first_nonempty_text(
        source.get("lineage_mode"),
        meta_source.get("lineage_mode"),
        lineage.get("mode") if isinstance(lineage, dict) else "",
    )
    lineage_parent_stage = first_nonempty_text(
        source.get("lineage_parent_stage"),
        meta_source.get("lineage_parent_stage"),
        lineage.get("parent_stage") if isinstance(lineage, dict) else "",
    )
    lineage_parent_receipt_path = first_nonempty_text(
        source.get("lineage_parent_receipt_path"),
        meta_source.get("lineage_parent_receipt_path"),
        lineage.get("parent_receipt_path") if isinstance(lineage, dict) else "",
    )
    lineage_parent_completion_token = first_nonempty_text(
        source.get("lineage_parent_completion_token"),
        meta_source.get("lineage_parent_completion_token"),
        lineage.get("parent_completion_token") if isinstance(lineage, dict) else "",
    )
    entity_identity_contract = normalize_entity_identity_contract(source, meta_source)
    schedulable_contract = normalize_schedulable_contract(
        source.get("schedulable_contract"),
        {
            **meta_source,
            **watchdog_receipt_contract,
            **wake_contract,
            **source_payload,
            **source,
        },
    )
    evidence_paths = unique_text_list(
        [str(item).strip() for item in source.get("evidence_paths", [])]
        if isinstance(source.get("evidence_paths"), list)
        else []
    )
    if not evidence_paths and isinstance(evidence_path_summary.get("paths"), list):
        evidence_paths = unique_text_list(
            [str(item).strip() for item in evidence_path_summary.get("paths", [])]
        )
    if artifact_sources:
        coverage_families = unique_text_list(
            coverage_families + list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_SOURCE_COVERAGE_ALIASES)
        )
        template_families = unique_text_list(
            template_families + list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_SOURCE_TEMPLATE_ALIASES)
        )
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases + list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_SOURCE_COVERAGE_ALIASES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases + list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_SOURCE_TEMPLATE_ALIASES)
        )
    if lineage:
        coverage_families = unique_text_list(
            coverage_families + list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_LINEAGE_COVERAGE_ALIASES)
        )
        template_families = unique_text_list(
            template_families + list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_LINEAGE_TEMPLATE_ALIASES)
        )
        resolution_coverage_aliases = unique_text_list(
            resolution_coverage_aliases + list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_LINEAGE_COVERAGE_ALIASES)
        )
        resolution_template_aliases = unique_text_list(
            resolution_template_aliases + list(SELF_ITERATE_STAGE_ARTIFACT_CONTRACT_LINEAGE_TEMPLATE_ALIASES)
        )
    receipt_handoff_contract = normalize_receipt_handoff_contract(
        source.get(RECEIPT_HANDOFF_CONTRACT_KIND),
        {
            **meta_source,
            **watchdog_receipt_contract,
            **wake_contract,
            **source,
        },
    )
    normalized: Dict[str, Any] = {
        "schema_version": normalize_finish_nonnegative_int(first_nonempty_text(source.get("schema_version"), "1")),
        "receipt_kind": first_nonempty_text(source.get("receipt_kind"), FAILURE_RECEIPT_COVERAGE_FAMILIES[0]),
        "snapshot_kind": first_nonempty_text(source.get("snapshot_kind"), FAILURE_RECEIPT_COVERAGE_FAMILIES[0]),
        "run_id": first_nonempty_text(source.get("run_id"), meta_source.get("run_id")),
        "repo": first_nonempty_text(source.get("repo"), meta_source.get("repo")),
        "stage": first_nonempty_text(source.get("stage"), watchdog_receipt_contract.get("stage"), meta_source.get("stage")),
        "decision": first_nonempty_text(
            source.get("decision"),
            watchdog_receipt_contract.get("decision"),
            meta_source.get("decision"),
        ),
        "outcome": first_nonempty_text(
            source.get("outcome"),
            watchdog_receipt_contract.get("outcome"),
            meta_source.get("outcome"),
        ),
        "reason_code": first_nonempty_text(
            source.get("reason_code"),
            watchdog_receipt_contract.get("reason_code"),
            meta_source.get("reason_code"),
        ),
        "decision_reason": first_nonempty_text(
            source.get("decision_reason"),
            watchdog_receipt_contract.get("reason_code"),
            meta_source.get("decision_reason"),
        ),
        "failure_reason": first_nonempty_text(
            source.get("failure_reason"),
            watchdog_receipt_contract.get("failure_reason"),
            meta_source.get("failure_reason"),
        ),
        "failure_mode": first_nonempty_text(
            source.get("failure_mode"),
            watchdog_receipt_contract.get("failure_mode"),
            meta_source.get("failure_mode"),
        ),
        "failure_class": first_nonempty_text(
            source.get("failure_class"),
            watchdog_receipt_contract.get("failure_class"),
            meta_source.get("failure_class"),
        ),
        "failure_family": first_nonempty_text(
            source.get("failure_family"),
            watchdog_receipt_contract.get("failure_family"),
            meta_source.get("failure_family"),
        ),
        "watchdog_repair_policy": first_nonempty_text(
            source.get("watchdog_repair_policy"),
            watchdog_receipt_contract.get("watchdog_repair_policy"),
            meta_source.get("watchdog_repair_policy"),
        ),
        "local_verdict": first_nonempty_text(
            source.get("local_verdict"),
            watchdog_receipt_contract.get("local_verdict"),
            meta_source.get("local_verdict"),
        ),
        "next_action": first_nonempty_text(
            source.get("next_action"),
            watchdog_receipt_contract.get("next_action"),
            meta_source.get("next_action"),
        ),
        "repairable": (
            bool(source.get("repairable"))
            if "repairable" in source
            else bool(watchdog_receipt_contract.get("repairable"))
            if "repairable" in watchdog_receipt_contract
            else bool(meta_source.get("repairable"))
        ),
        "issue_key": first_nonempty_text(source.get("issue_key"), meta_source.get("issue_key")),
        "restart_stage": first_nonempty_text(
            source.get("restart_stage"),
            watchdog_receipt_contract.get("restart_stage"),
            meta_source.get("restart_stage"),
        ),
        "repair_note": first_nonempty_text(source.get("repair_note"), meta_source.get("repair_note")),
        "blocking_key": first_nonempty_text(source.get("blocking_key"), meta_source.get("blocking_key")),
        "dependency_name": first_nonempty_text(
            source.get("dependency_name"),
            meta_source.get("dependency_name"),
            schedulable_contract.get("dependency_name") if isinstance(schedulable_contract, dict) else "",
        ),
        "next_eligible_at": first_nonempty_text(
            source.get("next_eligible_at"),
            source.get("next_retry_at"),
            meta_source.get("next_eligible_at"),
            meta_source.get("next_retry_at"),
            schedulable_contract.get("next_eligible_at") if isinstance(schedulable_contract, dict) else "",
        ),
        "retry_after_seconds": (
            coerce_int_like(source.get("retry_after_seconds"))
            if coerce_int_like(source.get("retry_after_seconds")) is not None
            else coerce_int_like(meta_source.get("retry_after_seconds"))
            if coerce_int_like(meta_source.get("retry_after_seconds")) is not None
            else schedulable_contract.get("retry_after_seconds")
            if isinstance(schedulable_contract, dict)
            else None
        ),
        "skip_reason_family": first_nonempty_text(
            source.get("skip_reason_family"),
            meta_source.get("skip_reason_family"),
        ),
        "wake_source": first_nonempty_text(
            source.get("wake_source"),
            meta_source.get("wake_source"),
            wake_contract.get("wake_source") if isinstance(wake_contract, dict) else "",
        ),
        "canonical_coverage_key": coverage_key,
        "coverage_key": coverage_key,
        "canonical_template_id": template_id,
        "template_id": template_id,
        "coverage_families": coverage_families,
        "template_families": template_families,
        "resolution_coverage_aliases": resolution_coverage_aliases,
        "resolution_coverage_keys": list(resolution_coverage_aliases),
        "resolution_template_aliases": resolution_template_aliases,
        "resolution_template_ids": list(resolution_template_aliases),
        "failure_receipt_path": failure_receipt_path,
        "source_path": source_path,
        "source_kind": source_kind,
        "fallback_origin": fallback_origin,
        "artifact_paths": artifact_paths,
        "artifact_sources": artifact_sources,
        "canonical_artifact_sources": canonical_artifact_sources,
        "critical_artifact_path": first_nonempty_text(
            source.get("critical_artifact_path"),
            watchdog_receipt_contract.get("critical_artifact_path"),
            meta_source.get("critical_artifact_path"),
        ),
        "evidence_path_summary": evidence_path_summary,
        "evidence_paths": evidence_paths,
        "failure_signature": first_nonempty_text(
            source.get("failure_signature"),
            watchdog_receipt_contract.get("failure_signature"),
            meta_source.get("failure_signature"),
        ),
        "watchdog_consumption_priority": first_nonempty_text(
            source.get("watchdog_consumption_priority"),
            meta_source.get("watchdog_consumption_priority"),
        ),
    }
    timeout_seconds = coerce_int_like(
        first_nonempty_text(
            source.get("timeout_seconds"),
            meta_source.get("timeout_seconds"),
            source_payload.get("timeout_seconds") if isinstance(source_payload, dict) else "",
        )
    )
    if timeout_seconds is not None:
        normalized["timeout_seconds"] = timeout_seconds
    stdout_tail = first_nonempty_text(
        source.get("stdout_tail"),
        meta_source.get("stdout_tail"),
        source_payload.get("stdout_tail") if isinstance(source_payload, dict) else "",
    )
    stderr_tail = first_nonempty_text(
        source.get("stderr_tail"),
        meta_source.get("stderr_tail"),
        source_payload.get("stderr_tail") if isinstance(source_payload, dict) else "",
    )
    raw_output_tail = first_nonempty_text(
        source.get("raw_output_tail"),
        meta_source.get("raw_output_tail"),
        source_payload.get("raw_output_tail") if isinstance(source_payload, dict) else "",
    )
    if stdout_tail:
        normalized["stdout_tail"] = stdout_tail
    if stderr_tail:
        normalized["stderr_tail"] = stderr_tail
    if raw_output_tail:
        normalized["raw_output_tail"] = raw_output_tail
    if not normalized["evidence_paths"]:
        normalized["evidence_paths"] = unique_text_list(
            list(artifact_paths.values()) + [normalized.get("critical_artifact_path", "")]
        )
    if not normalized["evidence_path_summary"] and normalized["evidence_paths"]:
        normalized["evidence_path_summary"] = {
            "path_count": len(normalized["evidence_paths"]),
            "paths": list(normalized["evidence_paths"]),
            "primary_path": first_nonempty_text(
                normalized.get("critical_artifact_path"),
                normalized["evidence_paths"][0],
            ),
        }
    if stage_runtime_contract:
        normalized["stage_runtime_contract"] = dict(stage_runtime_contract)
        for key in STAGE_RUNTIME_FINISH_DIAGNOSTIC_KEYS:
            if key in stage_runtime_contract:
                normalized[key] = stage_runtime_contract.get(key)
    if schedulable_contract:
        normalized["schedulable_contract"] = dict(schedulable_contract)
        normalized["resolution_coverage_aliases"] = unique_text_list(
            list(normalized.get("resolution_coverage_aliases", [])) + [SCHEDULABLE_CONTRACT_KIND]
        )
        normalized["resolution_coverage_keys"] = list(normalized["resolution_coverage_aliases"])
        normalized["resolution_template_aliases"] = unique_text_list(
            list(normalized.get("resolution_template_aliases", [])) + list(SCHEDULABLE_CONTRACT_TEMPLATE_FAMILIES)
        )
        normalized["resolution_template_ids"] = list(normalized["resolution_template_aliases"])
        for key in STAGE_OUTPUT_SCHEDULABLE_TOP_LEVEL_KEYS:
            if key not in schedulable_contract:
                continue
            if key == "queue_exhausted":
                if "queue_exhausted" not in normalized:
                    normalized["queue_exhausted"] = schedulable_contract.get("queue_exhausted")
                continue
            if not has_summary_value(normalized.get(key)):
                normalized[key] = schedulable_contract.get(key)
    if watchdog_receipt_contract:
        normalized["watchdog_receipt_contract"] = dict(watchdog_receipt_contract)
    if wake_contract:
        normalized["wake_contract"] = dict(wake_contract)
    if source_payload:
        normalized["source_payload"] = dict(source_payload)
    if lineage:
        normalized["lineage"] = dict(lineage)
    if lineage_mode:
        normalized["lineage_mode"] = lineage_mode
    if lineage_parent_stage:
        normalized["lineage_parent_stage"] = lineage_parent_stage
    if lineage_parent_receipt_path:
        normalized["lineage_parent_receipt_path"] = lineage_parent_receipt_path
    if lineage_parent_completion_token:
        normalized["lineage_parent_completion_token"] = lineage_parent_completion_token
    if entity_identity_contract:
        normalized["entity_identity_contract"] = dict(entity_identity_contract)
        normalized["entity_identity"] = dict(entity_identity_contract)
        for key in (
            "entity_id",
            "entity_kind",
            "external_id",
            "external_ids",
            "upstream_receipt_path",
            "completion_token",
        ):
            value = entity_identity_contract.get(key)
            if value in ("", None, [], {}):
                continue
            normalized[key] = value
    has_failure_signal = bool(
        normalized.get("failure_reason")
        or normalized.get("reason_code")
        or normalized.get("critical_artifact_path")
        or normalized.get("failure_receipt_path")
        or normalized.get("watchdog_receipt_contract")
    )
    return normalized if has_failure_signal else {}


def synthesize_failure_receipt_session_meta(meta: Any) -> Dict[str, Any]:
    if not isinstance(meta, dict) or not meta:
        return {}
    receipt = normalize_failure_receipt(
        meta.get("failure_receipt") if isinstance(meta.get("failure_receipt"), dict) else None,
        meta,
    )
    if not receipt:
        return {}
    result: Dict[str, Any] = {
        "failure_receipt": dict(receipt),
        "snapshot_kind": first_nonempty_text(meta.get("snapshot_kind"), receipt.get("snapshot_kind"), "failure_receipt"),
        "coverage_key": first_nonempty_text(meta.get("coverage_key"), receipt.get("coverage_key")),
        "template_id": first_nonempty_text(meta.get("template_id"), receipt.get("template_id")),
    }
    for key, value in receipt.items():
        if isinstance(value, dict):
            if value:
                result[key] = dict(value)
            continue
        if isinstance(value, list):
            if value:
                result[key] = list(value)
            continue
        if has_summary_value(value):
            result[key] = value
    return result


def normalize_cancel_receipt(value: Any, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta_source = dict(meta or {}) if isinstance(meta, dict) else {}
    source = dict(value or {}) if isinstance(value, dict) else {}
    if not source and isinstance(meta_source.get("cancel_receipt"), dict):
        source = dict(meta_source.get("cancel_receipt") or {})
    if not source and isinstance(meta_source.get("cancel_terminal_snapshot"), dict):
        source = dict(meta_source.get("cancel_terminal_snapshot") or {})
    if not source:
        meta_coverage_aliases = normalize_resolution_alias_list(
            meta_source.get("resolution_coverage_aliases", meta_source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        meta_template_aliases = normalize_resolution_alias_list(
            meta_source.get("resolution_template_aliases", meta_source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        meta_has_explicit_cancel_family = bool(
            first_nonempty_text(meta_source.get("receipt_kind")) in CANCEL_RECEIPT_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("snapshot_kind")) in CANCEL_RECEIPT_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("coverage_key")) in CANCEL_RECEIPT_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("template_id")) in CANCEL_RECEIPT_TEMPLATE_FAMILIES
            or any(alias in CANCEL_RECEIPT_COVERAGE_FAMILIES for alias in meta_coverage_aliases)
            or any(alias in CANCEL_RECEIPT_TEMPLATE_FAMILIES for alias in meta_template_aliases)
        )
        meta_has_inline_cancel_fields = bool(
            has_summary_value(meta_source.get("cancel_conclusion"))
            or has_summary_value(meta_source.get("canonical_conclusion_field"))
            or has_summary_value(meta_source.get("cancel_receipt_path"))
            or has_summary_value(meta_source.get("cancel_terminal_snapshot_path"))
            or has_summary_value(meta_source.get("terminal_snapshot_path"))
            or has_summary_value(meta_source.get("final_run_snapshot_path"))
            or has_summary_value(meta_source.get("cancelled_at"))
            or isinstance(meta_source.get("final_run_snapshot"), dict)
            or isinstance(meta_source.get("terminal_run_snapshot"), dict)
            or isinstance(meta_source.get("cancel_terminal_snapshot"), dict)
        )
        if not (meta_has_explicit_cancel_family or meta_has_inline_cancel_fields):
            return {}
        for key in (
            *CANCEL_RECEIPT_OPTIONAL_KEYS,
            "coverage_key",
            "template_id",
            "coverage_families",
            "template_families",
            "resolution_coverage_aliases",
            "resolution_coverage_keys",
            "resolution_template_aliases",
            "resolution_template_ids",
            "cancel_terminal_snapshot",
            "final_run_snapshot",
            "terminal_run_snapshot",
            "previous_stage_runtime_contract",
            "final_stage_runtime_contract",
            "stage_runtime_contract",
        ):
            if key in meta_source:
                source[key] = meta_source.get(key)
    if not source:
        return {}

    coverage_key = first_nonempty_text(
        source.get("canonical_coverage_key"),
        source.get("coverage_key"),
        meta_source.get("canonical_coverage_key"),
        meta_source.get("coverage_key"),
        CANCEL_RECEIPT_COVERAGE_FAMILIES[0],
    )
    template_id = first_nonempty_text(
        source.get("canonical_template_id"),
        source.get("template_id"),
        meta_source.get("canonical_template_id"),
        meta_source.get("template_id"),
        fallback_template_id(coverage_key),
        CANCEL_RECEIPT_TEMPLATE_FAMILIES[0],
    )
    coverage_families = unique_text_list(
        normalize_resolution_alias_list(source.get("coverage_families", []), kind="coverage_key")
        + normalize_resolution_alias_list(meta_source.get("coverage_families", []), kind="coverage_key")
        + list(CANCEL_RECEIPT_COVERAGE_FAMILIES)
    )
    template_families = unique_text_list(
        normalize_resolution_alias_list(source.get("template_families", []), kind="template_id")
        + normalize_resolution_alias_list(meta_source.get("template_families", []), kind="template_id")
        + list(CANCEL_RECEIPT_TEMPLATE_FAMILIES)
    )
    resolution_coverage_aliases = unique_text_list(
        normalize_resolution_alias_list(
            source.get("resolution_coverage_aliases", source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + normalize_resolution_alias_list(
            meta_source.get("resolution_coverage_aliases", meta_source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + coverage_families
    )
    resolution_template_aliases = unique_text_list(
        normalize_resolution_alias_list(
            source.get("resolution_template_aliases", source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + normalize_resolution_alias_list(
            meta_source.get("resolution_template_aliases", meta_source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + template_families
    )
    canonical_conclusion_field = first_nonempty_text(
        source.get("canonical_conclusion_field"),
        source.get("terminal_conclusion_field"),
        meta_source.get("canonical_conclusion_field"),
        meta_source.get("terminal_conclusion_field"),
        "cancel_conclusion",
    )
    cancel_conclusion = first_nonempty_text(
        source.get(canonical_conclusion_field),
        source.get("cancel_conclusion"),
        source.get("terminal_conclusion"),
        meta_source.get(canonical_conclusion_field),
        meta_source.get("cancel_conclusion"),
        meta_source.get("terminal_conclusion"),
        "cancelled",
    ).lower()
    cancelled_at = first_nonempty_text(
        source.get("cancelled_at"),
        source.get("cancel_triggered_at"),
        meta_source.get("cancelled_at"),
        meta_source.get("cancel_triggered_at"),
    )
    trigger_source = first_nonempty_text(
        source.get("trigger_source"),
        source.get("cancel_trigger_source"),
        source.get("cancel_source"),
        meta_source.get("trigger_source"),
        meta_source.get("cancel_trigger_source"),
        meta_source.get("cancel_source"),
        "operator_cancel",
    )
    previous_stage = first_nonempty_text(
        source.get("previous_stage"),
        source.get("pre_cancel_stage"),
        meta_source.get("previous_stage"),
        meta_source.get("pre_cancel_stage"),
    )
    previous_status = first_nonempty_text(
        source.get("previous_status"),
        source.get("pre_cancel_status"),
        meta_source.get("previous_status"),
        meta_source.get("pre_cancel_status"),
    )
    final_stage = first_nonempty_text(
        source.get("final_stage"),
        source.get("terminal_stage"),
        meta_source.get("final_stage"),
        meta_source.get("terminal_stage"),
        source.get("stage"),
        meta_source.get("stage"),
    )
    final_status = first_nonempty_text(
        source.get("final_status"),
        source.get("terminal_status"),
        meta_source.get("final_status"),
        meta_source.get("terminal_status"),
        source.get("status"),
        meta_source.get("status"),
    )
    cancel_receipt_path = first_nonempty_text(
        source.get("cancel_receipt_path"),
        meta_source.get("cancel_receipt_path"),
        source.get("source_path"),
        meta_source.get("source_path"),
    )
    cancel_terminal_snapshot_path = first_nonempty_text(
        source.get("cancel_terminal_snapshot_path"),
        source.get("terminal_snapshot_path"),
        source.get("final_run_snapshot_path"),
        meta_source.get("cancel_terminal_snapshot_path"),
        meta_source.get("terminal_snapshot_path"),
        meta_source.get("final_run_snapshot_path"),
    )
    source_path = first_nonempty_text(
        source.get("source_path"),
        meta_source.get("source_path"),
        cancel_receipt_path,
        cancel_terminal_snapshot_path,
    )
    inferred_source_kind = ""
    if cancel_receipt_path and source_path == cancel_receipt_path:
        inferred_source_kind = "cancel_receipt"
    elif cancel_terminal_snapshot_path and source_path == cancel_terminal_snapshot_path:
        inferred_source_kind = "cancel_terminal_snapshot"
    source_kind = first_nonempty_text(
        source.get("source_kind"),
        meta_source.get("source_kind"),
        inferred_source_kind,
        "cancel_receipt" if source_path else "",
    )
    stage_runtime_contract = normalize_finish_stage_runtime_contract(source)
    if not stage_runtime_contract:
        stage_runtime_contract = normalize_finish_stage_runtime_contract(meta_source)
    previous_stage_runtime_contract = normalize_finish_stage_runtime_contract(
        source.get("previous_stage_runtime_contract")
        if isinstance(source.get("previous_stage_runtime_contract"), dict)
        else None
    )
    if not previous_stage_runtime_contract:
        previous_stage_runtime_contract = normalize_finish_stage_runtime_contract(
            meta_source.get("previous_stage_runtime_contract")
            if isinstance(meta_source.get("previous_stage_runtime_contract"), dict)
            else None
        )
    final_stage_runtime_contract = normalize_finish_stage_runtime_contract(
        source.get("final_stage_runtime_contract")
        if isinstance(source.get("final_stage_runtime_contract"), dict)
        else stage_runtime_contract
    )
    completion_token = first_nonempty_text(
        source.get("completion_like_token"),
        source.get("terminal_completion_token"),
        source.get("completion_token"),
        stage_runtime_contract.get("completion_token") if isinstance(stage_runtime_contract, dict) else "",
        meta_source.get("completion_like_token"),
        meta_source.get("terminal_completion_token"),
        meta_source.get("completion_token"),
    )
    previous_completion_token = first_nonempty_text(
        source.get("previous_completion_token"),
        source.get("prior_completion_token"),
        meta_source.get("previous_completion_token"),
        meta_source.get("prior_completion_token"),
        previous_stage_runtime_contract.get("completion_token")
        if isinstance(previous_stage_runtime_contract, dict)
        else "",
    )
    final_run_snapshot = source.get("final_run_snapshot") if isinstance(source.get("final_run_snapshot"), dict) else {}
    if not final_run_snapshot and isinstance(source.get("terminal_run_snapshot"), dict):
        final_run_snapshot = dict(source.get("terminal_run_snapshot") or {})
    if not final_run_snapshot and isinstance(source.get("cancel_terminal_snapshot"), dict):
        final_run_snapshot = dict(source.get("cancel_terminal_snapshot", {}).get("final_run_snapshot") or {})
    if not final_run_snapshot and isinstance(meta_source.get("final_run_snapshot"), dict):
        final_run_snapshot = dict(meta_source.get("final_run_snapshot") or {})
    if not final_run_snapshot and isinstance(meta_source.get("terminal_run_snapshot"), dict):
        final_run_snapshot = dict(meta_source.get("terminal_run_snapshot") or {})
    if not final_run_snapshot and isinstance(meta_source.get("cancel_terminal_snapshot"), dict):
        final_run_snapshot = dict(meta_source.get("cancel_terminal_snapshot", {}).get("final_run_snapshot") or {})
    downstream_conclusion_field = first_nonempty_text(
        source.get("downstream_conclusion_field"),
        meta_source.get("downstream_conclusion_field"),
        canonical_conclusion_field,
    )
    terminal_snapshot_path = first_nonempty_text(
        source.get("terminal_snapshot_path"),
        meta_source.get("terminal_snapshot_path"),
        cancel_terminal_snapshot_path,
    )
    final_run_snapshot_path = first_nonempty_text(
        source.get("final_run_snapshot_path"),
        meta_source.get("final_run_snapshot_path"),
        terminal_snapshot_path,
        cancel_terminal_snapshot_path,
    )

    normalized: Dict[str, Any] = {
        "schema_version": normalize_finish_nonnegative_int(first_nonempty_text(source.get("schema_version"), "1")),
        "receipt_kind": first_nonempty_text(source.get("receipt_kind"), "cancel_receipt"),
        "snapshot_kind": first_nonempty_text(source.get("snapshot_kind"), meta_source.get("snapshot_kind"), "cancel_receipt"),
        "run_id": first_nonempty_text(source.get("run_id"), meta_source.get("run_id")),
        "repo": first_nonempty_text(source.get("repo"), meta_source.get("repo")),
        "trigger_source": trigger_source,
        "cancel_trigger_source": trigger_source,
        "cancelled_at": cancelled_at,
        "cancel_triggered_at": cancelled_at,
        "previous_stage": previous_stage,
        "pre_cancel_stage": previous_stage,
        "previous_status": previous_status,
        "pre_cancel_status": previous_status,
        "final_stage": final_stage,
        "terminal_stage": final_stage,
        "final_status": final_status,
        "terminal_status": final_status,
        "cancel_conclusion": cancel_conclusion,
        "terminal_conclusion": cancel_conclusion,
        "canonical_conclusion_field": canonical_conclusion_field,
        "terminal_conclusion_field": canonical_conclusion_field,
        "downstream_conclusion_field": downstream_conclusion_field,
        "reason_code": first_nonempty_text(
            source.get("reason_code"),
            meta_source.get("reason_code"),
            "operator_cancelled",
        ),
        "artifact_name": first_nonempty_text(
            source.get("artifact_name"),
            meta_source.get("artifact_name"),
            "cancel_terminal_snapshot" if source_kind == "cancel_terminal_snapshot" else "",
            "cancel_receipt",
        ),
        "cancel_receipt_path": cancel_receipt_path,
        "cancel_terminal_snapshot_path": cancel_terminal_snapshot_path,
        "terminal_snapshot_path": terminal_snapshot_path,
        "final_run_snapshot_path": final_run_snapshot_path,
        "source_path": source_path,
        "source_kind": source_kind,
        "completion_token": completion_token,
        "completion_like_token": completion_token,
        "terminal_completion_token": completion_token,
        "previous_completion_token": previous_completion_token,
        "canonical_coverage_key": coverage_key,
        "coverage_key": coverage_key,
        "canonical_template_id": template_id,
        "template_id": template_id,
        "coverage_families": coverage_families,
        "template_families": template_families,
        "resolution_coverage_aliases": resolution_coverage_aliases,
        "resolution_coverage_keys": list(resolution_coverage_aliases),
        "resolution_template_aliases": resolution_template_aliases,
        "resolution_template_ids": list(resolution_template_aliases),
        "final_run_snapshot": dict(final_run_snapshot),
        "terminal_run_snapshot": dict(final_run_snapshot),
    }
    if stage_runtime_contract:
        normalized["stage_runtime_contract"] = dict(stage_runtime_contract)
    if previous_stage_runtime_contract:
        normalized["previous_stage_runtime_contract"] = dict(previous_stage_runtime_contract)
    if final_stage_runtime_contract:
        normalized["final_stage_runtime_contract"] = dict(final_stage_runtime_contract)
    return normalized if (
        has_summary_value(cancelled_at)
        or has_summary_value(previous_stage)
        or has_summary_value(cancel_conclusion)
        or bool(final_run_snapshot)
        or bool(stage_runtime_contract)
    ) else {}


def normalize_contract_evidence_entry(value: Any, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    source = dict(value or {})
    meta_source = dict(meta or {}) if isinstance(meta, dict) else {}
    coverage_key = first_nonempty_text(
        source.get("canonical_coverage_key"),
        source.get("coverage_key"),
    )
    template_id = first_nonempty_text(
        source.get("canonical_template_id"),
        source.get("template_id"),
        fallback_template_id(coverage_key),
    )
    if not coverage_key and not template_id:
        return {}
    shared_verdict_receipt_path = first_nonempty_text(source.get("shared_verdict_receipt_path"))
    shared_observation_envelope_path = first_nonempty_text(source.get("shared_observation_envelope_path"))
    source_path = first_nonempty_text(
        source.get("source_path"),
        shared_verdict_receipt_path,
        shared_observation_envelope_path,
        source.get("path"),
    )
    inferred_source_kind = ""
    if source_path and shared_verdict_receipt_path and source_path == shared_verdict_receipt_path:
        inferred_source_kind = "shared_verdict_receipt"
    elif source_path and shared_observation_envelope_path and source_path == shared_observation_envelope_path:
        inferred_source_kind = "shared_observation_envelope"
    source_kind = first_nonempty_text(source.get("source_kind"), inferred_source_kind)
    fallback_origin = first_nonempty_text(
        source.get("fallback_origin"),
        "shared_observation_envelope"
        if source_kind == "shared_observation_envelope" and not shared_verdict_receipt_path
        else "",
    )
    coverage_families = unique_text_list(
        ([coverage_key] if coverage_key else [])
        + normalize_resolution_alias_list(source.get("coverage_families", []), kind="coverage_key")
        + normalize_resolution_alias_list(
            source.get("resolution_coverage_aliases", source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
    )
    template_families = unique_text_list(
        ([template_id] if template_id else [])
        + normalize_resolution_alias_list(source.get("template_families", []), kind="template_id")
        + normalize_resolution_alias_list(
            source.get("resolution_template_aliases", source.get("resolution_template_ids", [])),
            kind="template_id",
        )
    )
    resolution_coverage_aliases = unique_text_list(
        ([coverage_key] if coverage_key else [])
        + normalize_resolution_alias_list(
            source.get("resolution_coverage_aliases", source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + coverage_families
    )
    resolution_template_aliases = unique_text_list(
        ([template_id] if template_id else [])
        + normalize_resolution_alias_list(
            source.get("resolution_template_aliases", source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + template_families
    )
    normalized: Dict[str, Any] = {
        "canonical_coverage_key": coverage_key,
        "coverage_key": coverage_key,
        "canonical_template_id": template_id,
        "template_id": template_id,
        "coverage_families": coverage_families,
        "template_families": template_families,
        "resolution_coverage_aliases": resolution_coverage_aliases,
        "resolution_coverage_keys": list(resolution_coverage_aliases),
        "resolution_template_aliases": resolution_template_aliases,
        "resolution_template_ids": list(resolution_template_aliases),
        "source_path": source_path,
        "source_kind": source_kind,
        "fallback_origin": fallback_origin,
    }
    receipt_handoff_contract = normalize_receipt_handoff_contract(
        source.get(RECEIPT_HANDOFF_CONTRACT_KIND),
        {**meta_source, **source},
    )
    if receipt_handoff_contract:
        normalized[RECEIPT_HANDOFF_CONTRACT_KIND] = dict(receipt_handoff_contract)
        for key in RECEIPT_HANDOFF_OPTIONAL_KEYS:
            if key == RECEIPT_HANDOFF_CONTRACT_KIND:
                continue
            value = receipt_handoff_contract.get(key)
            if value in ("", None, [], {}):
                continue
            normalized[key] = value
    for key in (
        "artifact_name",
        "legacy_alias",
        "missing_reason",
        "shared_verdict_receipt_path",
        "shared_observation_envelope_path",
    ):
        value = source.get(key)
        if has_summary_value(value):
            normalized[key] = value
    for key in ("artifact_sources",):
        value = source.get(key)
        if isinstance(value, dict) and value:
            normalized[key] = dict(value)
    stage_runtime_contract = normalize_finish_stage_runtime_contract(source)
    if not stage_runtime_contract:
        stage_runtime_contract = normalize_finish_stage_runtime_contract(meta_source)
    if stage_runtime_contract:
        normalized["stage_runtime_contract"] = dict(stage_runtime_contract)
        for key in STAGE_RUNTIME_FINISH_DIAGNOSTIC_KEYS:
            if key in stage_runtime_contract:
                normalized[key] = stage_runtime_contract.get(key)
    normalized_gap_bucket_summary = normalize_gap_bucket_summary(
        source.get("gap_bucket_summary"),
        fallback_gap_bucket=source.get("gap_bucket"),
    )
    normalized_gap_bucket = normalize_gap_bucket(
        source.get("gap_bucket")
        or normalized_gap_bucket_summary.get("primary_bucket", "")
    )
    if normalized_gap_bucket:
        normalized["gap_bucket"] = normalized_gap_bucket
    if normalized_gap_bucket_summary:
        normalized["gap_bucket_summary"] = normalized_gap_bucket_summary
        for key in ("blocking_signatures",):
            value = normalized_gap_bucket_summary.get(key)
            if isinstance(value, list) and value:
                normalized[key] = list(value)
    entity_identity_contract = normalize_entity_identity_contract(source, meta_source)
    if entity_identity_contract:
        normalized["entity_identity_contract"] = dict(entity_identity_contract)
        normalized["entity_identity"] = dict(entity_identity_contract)
        for key in (
            "entity_id",
            "entity_kind",
            "external_id",
            "external_ids",
            "upstream_receipt_path",
            "completion_token",
        ):
            value = entity_identity_contract.get(key)
            if value in ("", None, [], {}):
                continue
            normalized[key] = value
        normalized["coverage_families"] = unique_text_list(
            list(normalized.get("coverage_families", []))
            + list(ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES)
        )
        normalized["template_families"] = unique_text_list(
            list(normalized.get("template_families", []))
            + list(ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES)
        )
        normalized["resolution_coverage_aliases"] = unique_text_list(
            list(normalized.get("resolution_coverage_aliases", []))
            + list(ENTITY_IDENTITY_CONTRACT_COVERAGE_FAMILIES)
        )
        normalized["resolution_coverage_keys"] = list(normalized["resolution_coverage_aliases"])
        normalized["resolution_template_aliases"] = unique_text_list(
            list(normalized.get("resolution_template_aliases", []))
            + list(ENTITY_IDENTITY_CONTRACT_TEMPLATE_FAMILIES)
        )
        normalized["resolution_template_ids"] = list(normalized["resolution_template_aliases"])
    return normalized


def normalize_contract_evidence_list(values: Any, meta: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    if isinstance(values, dict):
        iterable = [values]
    elif isinstance(values, list):
        iterable = values
    else:
        iterable = []
    normalized_entries: List[Dict[str, Any]] = []
    for item in iterable:
        normalized = normalize_contract_evidence_entry(item, meta=meta)
        if normalized:
            normalized_entries.append(normalized)
    return normalized_entries


def has_shared_verdict_receipt(meta: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(meta, dict):
        return False
    contract = normalize_shared_verdict_receipt(meta.get("shared_verdict_receipt"), meta)
    if contract:
        return True
    inline = normalize_shared_verdict_receipt(None, meta)
    return bool(inline)


def synthesize_cancel_receipt_session_meta(meta: Any) -> Dict[str, Any]:
    if not isinstance(meta, dict) or not meta:
        return {}
    receipt = normalize_cancel_receipt(
        meta.get("cancel_receipt") if isinstance(meta.get("cancel_receipt"), dict) else None,
        meta,
    )
    if not receipt:
        return {}
    result: Dict[str, Any] = {
        "cancel_receipt": dict(receipt),
        "snapshot_kind": first_nonempty_text(meta.get("snapshot_kind"), receipt.get("snapshot_kind"), "cancel_receipt"),
        "coverage_key": first_nonempty_text(meta.get("coverage_key"), receipt.get("coverage_key")),
        "template_id": first_nonempty_text(meta.get("template_id"), receipt.get("template_id")),
    }
    for key, value in receipt.items():
        if isinstance(value, dict):
            if value:
                result[key] = dict(value)
            continue
        if isinstance(value, list):
            if value:
                result[key] = list(value)
            continue
        if has_summary_value(value):
            result[key] = value
    return result


def normalize_reprove_structured_poc_handoff(value: Any, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    def _copy_json_like(item: Any) -> Any:
        if isinstance(item, dict):
            return {str(key): _copy_json_like(val) for key, val in item.items()}
        if isinstance(item, list):
            return [_copy_json_like(val) for val in item]
        if isinstance(item, tuple):
            return [_copy_json_like(val) for val in item]
        return item

    meta_source = dict(meta or {}) if isinstance(meta, dict) else {}
    source = dict(value or {}) if isinstance(value, dict) else {}
    if not source and isinstance(meta_source.get("reprove_structured_poc_handoff"), dict):
        source = dict(meta_source.get("reprove_structured_poc_handoff") or {})
    confirmed_artifact_payload = (
        meta_source.get("confirmed_artifact_payload")
        if isinstance(meta_source.get("confirmed_artifact_payload"), dict)
        else {}
    )
    upstream_evidence = meta_source.get("upstream_evidence") if isinstance(meta_source.get("upstream_evidence"), dict) else {}
    local_verdict = meta_source.get("local_verdict") if isinstance(meta_source.get("local_verdict"), dict) else {}
    for candidate in (confirmed_artifact_payload, upstream_evidence, local_verdict):
        nested = candidate.get("reprove_structured_poc_handoff") if isinstance(candidate.get("reprove_structured_poc_handoff"), dict) else {}
        if nested:
            merged = dict(nested)
            merged.update(source)
            source = merged
    handoff_path_hint = first_nonempty_text(
        source.get("reprove_structured_poc_handoff_path"),
        meta_source.get("reprove_structured_poc_handoff_path"),
        confirmed_artifact_payload.get("reprove_structured_poc_handoff_path"),
        upstream_evidence.get("reprove_structured_poc_handoff_path"),
        local_verdict.get("reprove_structured_poc_handoff_path"),
    )
    if not handoff_path_hint and first_nonempty_text(meta_source.get("source_kind")) == REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES[0]:
        handoff_path_hint = first_nonempty_text(meta_source.get("source_path"))
    file_source = load_json_dict_from_path(handoff_path_hint)
    if file_source:
        file_source.update(source)
        source = file_source
    if not source:
        meta_coverage_aliases = normalize_resolution_alias_list(
            meta_source.get("resolution_coverage_aliases", meta_source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        meta_template_aliases = normalize_resolution_alias_list(
            meta_source.get("resolution_template_aliases", meta_source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        meta_has_explicit_family = bool(
            first_nonempty_text(meta_source.get("receipt_kind")) in REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("snapshot_kind")) in REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("coverage_key")) in REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES
            or first_nonempty_text(meta_source.get("template_id")) in REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES
            or any(alias in REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES for alias in meta_coverage_aliases)
            or any(alias in REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES for alias in meta_template_aliases)
        )
        meta_has_inline_fields = bool(
            has_summary_value(meta_source.get("reprove_structured_poc_handoff_path"))
            or isinstance(meta_source.get("items"), list)
            or isinstance(meta_source.get("parse_failure_reason_codes"), list)
            or has_summary_value(meta_source.get("reprove_summary_path"))
            or has_summary_value(meta_source.get("reprove_stage_receipt_path"))
            or has_summary_value(meta_source.get("reprove_shared_verdict_receipt_path"))
        )
        if not (meta_has_explicit_family or meta_has_inline_fields):
            return {}
        for key in (
            "schema_version",
            "contract_kind",
            "receipt_kind",
            "snapshot_kind",
            "run_id",
            "repo",
            "stage",
            "checked_at",
            "verification_mode",
            "report_dir",
            "reprove_summary_path",
            "reprove_feedback_path",
            "reprove_structured_poc_handoff_path",
            "reprove_shared_verdict_receipt_path",
            "reprove_shared_observation_envelope_path",
            "reprove_stage_receipt_path",
            "passed_vulns",
            "rejected_vulns",
            "verification_failures",
            "failed_vulns",
            "parse_failure_reason_codes",
            "artifact_paths",
            "items",
            "coverage_key",
            "template_id",
            "coverage_families",
            "template_families",
            "resolution_coverage_aliases",
            "resolution_coverage_keys",
            "resolution_template_aliases",
            "resolution_template_ids",
            "source_path",
            "source_kind",
            "fallback_origin",
        ):
            if key in meta_source:
                source[key] = meta_source.get(key)
    if not source:
        return {}

    coverage_key = first_nonempty_text(
        source.get("canonical_coverage_key"),
        source.get("coverage_key"),
        meta_source.get("canonical_coverage_key"),
        meta_source.get("coverage_key"),
        REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES[0],
    )
    template_id = first_nonempty_text(
        source.get("canonical_template_id"),
        source.get("template_id"),
        meta_source.get("canonical_template_id"),
        meta_source.get("template_id"),
        fallback_template_id(coverage_key),
        REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES[0],
    )
    coverage_families = unique_text_list(
        normalize_resolution_alias_list(source.get("coverage_families", []), kind="coverage_key")
        + normalize_resolution_alias_list(meta_source.get("coverage_families", []), kind="coverage_key")
        + list(REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES)
    )
    template_families = unique_text_list(
        normalize_resolution_alias_list(source.get("template_families", []), kind="template_id")
        + normalize_resolution_alias_list(meta_source.get("template_families", []), kind="template_id")
        + list(REPROVE_STRUCTURED_POC_HANDOFF_TEMPLATE_FAMILIES)
    )
    resolution_coverage_aliases = unique_text_list(
        normalize_resolution_alias_list(
            source.get("resolution_coverage_aliases", source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + normalize_resolution_alias_list(
            meta_source.get("resolution_coverage_aliases", meta_source.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + coverage_families
    )
    resolution_template_aliases = unique_text_list(
        normalize_resolution_alias_list(
            source.get("resolution_template_aliases", source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + normalize_resolution_alias_list(
            meta_source.get("resolution_template_aliases", meta_source.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + template_families
    )
    source_path = first_nonempty_text(
        source.get("source_path"),
        source.get("reprove_structured_poc_handoff_path"),
        meta_source.get("source_path"),
        handoff_path_hint,
    )
    source_kind = first_nonempty_text(
        source.get("source_kind"),
        meta_source.get("source_kind"),
        REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES[0] if source_path else "",
    )
    fallback_origin = first_nonempty_text(
        source.get("fallback_origin"),
        meta_source.get("fallback_origin"),
        "reprove_summary",
    )
    normalized: Dict[str, Any] = {
        "schema_version": normalize_finish_nonnegative_int(first_nonempty_text(source.get("schema_version"), "1")),
        "contract_kind": first_nonempty_text(source.get("contract_kind"), REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES[0]),
        "receipt_kind": first_nonempty_text(source.get("receipt_kind"), REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES[0]),
        "snapshot_kind": first_nonempty_text(source.get("snapshot_kind"), REPROVE_STRUCTURED_POC_HANDOFF_COVERAGE_FAMILIES[0]),
        "run_id": first_nonempty_text(source.get("run_id"), meta_source.get("run_id")),
        "repo": first_nonempty_text(source.get("repo"), meta_source.get("repo")),
        "stage": first_nonempty_text(source.get("stage"), meta_source.get("stage")),
        "checked_at": first_nonempty_text(source.get("checked_at"), meta_source.get("checked_at")),
        "verification_mode": first_nonempty_text(source.get("verification_mode"), meta_source.get("verification_mode")),
        "report_dir": first_nonempty_text(source.get("report_dir"), meta_source.get("report_dir")),
        "reprove_summary_path": first_nonempty_text(source.get("reprove_summary_path")),
        "reprove_feedback_path": first_nonempty_text(source.get("reprove_feedback_path")),
        "reprove_structured_poc_handoff_path": first_nonempty_text(
            source.get("reprove_structured_poc_handoff_path"),
            handoff_path_hint,
        ),
        "reprove_shared_verdict_receipt_path": first_nonempty_text(source.get("reprove_shared_verdict_receipt_path")),
        "reprove_shared_observation_envelope_path": first_nonempty_text(
            source.get("reprove_shared_observation_envelope_path")
        ),
        "reprove_stage_receipt_path": first_nonempty_text(source.get("reprove_stage_receipt_path")),
        "passed_vulns": _copy_json_like(source.get("passed_vulns")) if isinstance(source.get("passed_vulns"), list) else [],
        "rejected_vulns": _copy_json_like(source.get("rejected_vulns")) if isinstance(source.get("rejected_vulns"), list) else [],
        "verification_failures": _copy_json_like(source.get("verification_failures"))
        if isinstance(source.get("verification_failures"), list)
        else [],
        "failed_vulns": _copy_json_like(source.get("failed_vulns")) if isinstance(source.get("failed_vulns"), list) else [],
        "parse_failure_reason_codes": _copy_json_like(source.get("parse_failure_reason_codes"))
        if isinstance(source.get("parse_failure_reason_codes"), list)
        else [],
        "artifact_paths": _copy_json_like(source.get("artifact_paths")) if isinstance(source.get("artifact_paths"), list) else [],
        "items": _copy_json_like(source.get("items")) if isinstance(source.get("items"), list) else [],
        "canonical_coverage_key": coverage_key,
        "coverage_key": coverage_key,
        "canonical_template_id": template_id,
        "template_id": template_id,
        "coverage_families": coverage_families,
        "template_families": template_families,
        "resolution_coverage_aliases": resolution_coverage_aliases,
        "resolution_coverage_keys": list(resolution_coverage_aliases),
        "resolution_template_aliases": resolution_template_aliases,
        "resolution_template_ids": list(resolution_template_aliases),
        "source_path": source_path,
        "source_kind": source_kind,
        "fallback_origin": fallback_origin,
    }
    stage_runtime_contract = normalize_finish_stage_runtime_contract(source)
    if not stage_runtime_contract:
        stage_runtime_contract = normalize_finish_stage_runtime_contract(meta_source)
    if stage_runtime_contract:
        normalized["stage_runtime_contract"] = dict(stage_runtime_contract)
    return normalized if (
        has_summary_value(normalized.get("reprove_structured_poc_handoff_path"))
        or bool(normalized.get("items"))
        or bool(normalized.get("artifact_paths"))
        or bool(normalized.get("parse_failure_reason_codes"))
    ) else {}


def synthesize_shared_verdict_session_meta(meta: Any) -> Dict[str, Any]:
    if not isinstance(meta, dict) or not meta:
        return {}
    receipt = normalize_shared_verdict_receipt(
        meta.get("shared_verdict_receipt") if isinstance(meta.get("shared_verdict_receipt"), dict) else None,
        meta,
    )
    if not receipt:
        return {}
    result: Dict[str, Any] = {
        "shared_verdict_receipt": dict(receipt),
        "snapshot_kind": first_nonempty_text(meta.get("snapshot_kind"), "shared_verdict_receipt"),
        "coverage_key": first_nonempty_text(meta.get("coverage_key"), receipt.get("coverage_key")),
        "template_id": first_nonempty_text(meta.get("template_id"), receipt.get("template_id")),
    }
    for key, value in receipt.items():
        if isinstance(value, dict):
            if value:
                result[key] = dict(value)
            continue
        if isinstance(value, list):
            if value:
                result[key] = list(value)
            continue
        if has_summary_value(value):
            result[key] = value
    return result


def synthesize_stage_receipt_session_meta(meta: Any) -> Dict[str, Any]:
    if not isinstance(meta, dict) or not meta:
        return {}
    receipt = normalize_stage_receipt(
        meta.get("stage_receipt") if isinstance(meta.get("stage_receipt"), dict) else None,
        meta,
    )
    if not receipt:
        return {}
    result: Dict[str, Any] = {
        "stage_receipt": dict(receipt),
        "snapshot_kind": first_nonempty_text(meta.get("snapshot_kind"), receipt.get("snapshot_kind"), "stage_receipt"),
        "coverage_key": first_nonempty_text(meta.get("coverage_key"), receipt.get("coverage_key")),
        "template_id": first_nonempty_text(meta.get("template_id"), receipt.get("template_id")),
    }
    for key, value in receipt.items():
        if isinstance(value, dict):
            if value:
                result[key] = dict(value)
            continue
        if isinstance(value, list):
            if value:
                result[key] = list(value)
            continue
        if has_summary_value(value):
            result[key] = value
    return result


def synthesize_self_iterate_execute_session_meta(meta: Any) -> Dict[str, Any]:
    if not isinstance(meta, dict) or not meta:
        return {}
    contract_source = (
        meta.get("self_iterate_execute_decision_contract")
        if isinstance(meta.get("self_iterate_execute_decision_contract"), dict)
        else {}
    )
    contract = normalize_self_iterate_execute_decision_contract(
        contract_source,
        meta,
    )
    if not contract:
        return {}

    result: Dict[str, Any] = {
        "self_iterate_execute_decision_contract": dict(contract),
        "snapshot_kind": first_nonempty_text(meta.get("snapshot_kind"), "self_iterate_execute"),
        "coverage_key": first_nonempty_text(meta.get("coverage_key"), "structured_decision_receipt"),
        "template_id": first_nonempty_text(meta.get("template_id"), "fallback.structured_decision_receipt"),
    }
    for key, value in contract.items():
        if key == "decision_basis":
            continue
        current = result.get(key)
        if key not in result or current in ("", None) or current == {}:
            result[key] = value

    merged_meta = dict(meta)
    merged_meta["self_iterate_execute_decision_contract"] = dict(contract)
    decision_basis = normalize_finish_decision_basis(merged_meta)
    if decision_basis:
        result["decision_basis"] = dict(decision_basis)
        for key in SELF_ITERATE_EXECUTE_DECISION_BASIS_KEYS:
            value = decision_basis.get(key)
            if value in ("", None):
                continue
            result[key] = value
        for key in ("decision", "outcome", "reason_code", "decision_reason", "noop_reason_code"):
            value = decision_basis.get(key)
            if value in ("", None):
                continue
            result[key] = value

    for key in ("snapshot_kind", "review_path", "plan_path", "execute_path"):
        value = meta.get(key)
        if has_summary_value(value):
            result[key] = value
    if "plan_path" not in result:
        plan_path = first_nonempty_text(contract.get("source_cursor"))
        if plan_path and "/" in plan_path:
            result["plan_path"] = plan_path
    if "execute_path" not in result:
        execute_path = first_nonempty_text(contract.get("handled_cursor"))
        if execute_path and "/" in execute_path:
            result["execute_path"] = execute_path
    for key in ("artifact_sources", "canonical_artifact_sources", "skipped_reason_counts", "skipped_action_titles", "reconciled_fingerprints"):
        value = meta.get(key)
        if isinstance(value, dict) and value:
            result[key] = dict(value)
            continue
        if isinstance(value, list) and value:
            result[key] = list(value)
    if isinstance(meta.get("reconcile_summary"), dict) and meta.get("reconcile_summary"):
        result["reconcile_summary"] = dict(meta.get("reconcile_summary") or {})

    coverage_families = unique_text_list(
        normalize_resolution_alias_list(meta.get("coverage_families", []), kind="coverage_key")
        + ["structured_decision_receipt"]
    )
    template_families = unique_text_list(
        normalize_resolution_alias_list(meta.get("template_families", []), kind="template_id")
        + ["fallback.structured_decision_receipt"]
    )
    resolution_coverage_aliases = unique_text_list(
        normalize_resolution_alias_list(
            meta.get("resolution_coverage_aliases", meta.get("resolution_coverage_keys", [])),
            kind="coverage_key",
        )
        + coverage_families
    )
    resolution_template_aliases = unique_text_list(
        normalize_resolution_alias_list(
            meta.get("resolution_template_aliases", meta.get("resolution_template_ids", [])),
            kind="template_id",
        )
        + template_families
    )
    if coverage_families:
        result["coverage_families"] = coverage_families
    if template_families:
        result["template_families"] = template_families
    if resolution_coverage_aliases:
        result["resolution_coverage_aliases"] = resolution_coverage_aliases
    if resolution_template_aliases:
        result["resolution_template_aliases"] = resolution_template_aliases
    return result


def merge_session_meta_values(base: Any, updates: Any) -> Dict[str, Any]:
    merged = dict(base) if isinstance(base, dict) else {}
    if not isinstance(updates, dict):
        return merged
    for key, value in updates.items():
        if key == "collect_summary":
            merged[key] = merge_collect_summary_values(merged.get(key), value)
            continue
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            nested = dict(merged.get(key) or {})
            nested.update(value)
            merged[key] = nested
        else:
            merged[key] = value
    collect_summary_candidate = synthesize_collect_summary_session_meta(merged)
    if collect_summary_candidate:
        merged["collect_summary"] = merge_collect_summary_values(merged.get("collect_summary"), collect_summary_candidate)
        for key in COLLECT_SUMMARY_SESSION_META_KEYS:
            if key not in collect_summary_candidate:
                continue
            value = collect_summary_candidate.get(key)
            if isinstance(value, dict):
                if value:
                    merged[key] = dict(value)
                continue
            if has_summary_value(value):
                merged[key] = value
    self_iterate_start_candidate = synthesize_self_iterate_start_session_meta(merged)
    if self_iterate_start_candidate:
        for key, value in self_iterate_start_candidate.items():
            if isinstance(value, dict):
                if value:
                    merged[key] = dict(value)
                continue
            if isinstance(value, list):
                if value:
                    merged[key] = list(value)
                continue
            if has_summary_value(value):
                merged[key] = value
    self_iterate_execute_candidate = synthesize_self_iterate_execute_session_meta(merged)
    if self_iterate_execute_candidate:
        for key, value in self_iterate_execute_candidate.items():
            if isinstance(value, dict):
                if value:
                    merged[key] = dict(value)
                continue
            if isinstance(value, list):
                if value:
                    merged[key] = list(value)
                continue
            if has_summary_value(value):
                merged[key] = value
    cancel_receipt_candidate = synthesize_cancel_receipt_session_meta(merged)
    if cancel_receipt_candidate:
        for key, value in cancel_receipt_candidate.items():
            if isinstance(value, dict):
                if value:
                    merged[key] = dict(value)
                continue
            if isinstance(value, list):
                if value:
                    merged[key] = list(value)
                continue
            if has_summary_value(value):
                merged[key] = value
    shared_verdict_candidate = synthesize_shared_verdict_session_meta(merged)
    if shared_verdict_candidate:
        for key, value in shared_verdict_candidate.items():
            if isinstance(value, dict):
                if value:
                    merged[key] = dict(value)
                continue
            if isinstance(value, list):
                if value:
                    merged[key] = list(value)
                continue
            if has_summary_value(value):
                merged[key] = value
    stage_receipt_candidate = synthesize_stage_receipt_session_meta(merged)
    if stage_receipt_candidate:
        for key, value in stage_receipt_candidate.items():
            if isinstance(value, dict):
                if value:
                    merged[key] = dict(value)
                continue
            if isinstance(value, list):
                if value:
                    merged[key] = list(value)
                continue
            if has_summary_value(value):
                merged[key] = value
    failure_receipt_candidate = synthesize_failure_receipt_session_meta(merged)
    if failure_receipt_candidate:
        for key, value in failure_receipt_candidate.items():
            if isinstance(value, dict):
                if value:
                    merged[key] = dict(value)
                continue
            if isinstance(value, list):
                if value:
                    merged[key] = list(value)
                continue
            if has_summary_value(value):
                merged[key] = value
    contract_evidence_source: Any = merged.get("contract_evidence")
    if not contract_evidence_source and isinstance(merged.get("failure_receipt"), dict):
        contract_evidence_source = [merged.get("failure_receipt")]
    contract_evidence_candidate = normalize_contract_evidence_list(contract_evidence_source, merged)
    if contract_evidence_candidate:
        merged["contract_evidence"] = contract_evidence_candidate
    return merged


def load_session_meta(session_path: Path) -> Dict[str, Any]:
    if not session_path.exists():
        return {}
    base: Dict[str, Any] = {}
    merged_meta: Dict[str, Any] = {}
    for line in session_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            item = json.loads(line)
        except Exception:
            continue
        if not isinstance(item, dict):
            continue
        message = str(item.get("message", "")).strip()
        context = item.get("context")
        if not isinstance(context, dict):
            continue
        if message == "session started":
            base = dict(context)
            if isinstance(context.get("meta"), dict):
                merged_meta = merge_session_meta_values(merged_meta, context.get("meta"))
        elif message == "session meta updated":
            if isinstance(context.get("meta"), dict):
                merged_meta = merge_session_meta_values(merged_meta, context.get("meta"))
            for key in ("task", "run_id"):
                if key in context and not base.get(key):
                    base[key] = context.get(key)
    if not base and not merged_meta:
        return {}
    result = dict(base)
    if merged_meta:
        result["meta"] = merged_meta
    elif isinstance(base.get("meta"), dict):
        result["meta"] = dict(base.get("meta") or {})
    return result


def append_event(session_path: Path, level: str, message: str, context: Optional[Dict[str, Any]] = None) -> None:
    session_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": now_iso(),
        "level": str(level or "info"),
        "message": str(message or "").strip(),
    }
    if context:
        entry["context"] = context
    with session_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def load_recent_events(session_path: Path, limit: int = 80) -> List[Dict[str, Any]]:
    if not session_path.exists():
        return []
    lines = session_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-limit:]
    events: List[Dict[str, Any]] = []
    for line in lines:
        try:
            item = json.loads(line)
        except Exception:
            continue
        if isinstance(item, dict):
            events.append(item)
    return events


def summarize_idle_sample_for_evidence(sample: Any) -> str:
    if not isinstance(sample, dict):
        return squish_text(sample, 80)
    label = (
        str(sample.get("run_id", "")).strip()
        or str(sample.get("blocking_key", "")).strip()
        or str(sample.get("reason_code", "")).strip()
        or "sample"
    )
    details: List[str] = []
    stage = str(sample.get("stage", "")).strip()
    if stage:
        details.append(f"stage={stage}")
    status = str(sample.get("status", "")).strip()
    if status:
        details.append(f"status={status}")
    reason_code = str(sample.get("reason_code", "")).strip()
    if reason_code:
        details.append(f"reason={reason_code}")
    actionable_state = str(sample.get("actionable_state", "")).strip()
    if actionable_state and actionable_state != reason_code:
        details.append(f"state={actionable_state}")
    summary = str(sample.get("summary", "")).strip()
    if summary:
        details.append(f"summary={summary}")
    rendered = label if not details else f"{label}({', '.join(details)})"
    return squish_text(rendered, 140)


def summarize_evidence_context_value(key: str, value: Any) -> str:
    if key in {"representative_runs", "blocking_samples"} and isinstance(value, list):
        rendered = "; ".join(summarize_idle_sample_for_evidence(item) for item in value[:3] if item is not None)
        return f"[{rendered}]" if rendered else "[]"
    if key == "decision_basis" and isinstance(value, dict):
        preferred = {
            sub_key: value.get(sub_key)
            for sub_key in (
                "decision",
                "reason_code",
                "compare_key",
                "input_watermark",
                "handled_watermark",
                "next_expected_trigger",
                "lock_state",
            )
            if has_summary_value(value.get(sub_key))
        }
        return squish_text(json.dumps(preferred or value, ensure_ascii=False, sort_keys=True), 140)
    return squish_text(value, 80)


def build_suggestion_evidence(events: List[Dict[str, Any]], limit: int = 6) -> List[Dict[str, str]]:
    evidence: List[Dict[str, str]] = []
    for item in events[-limit:]:
        context = item.get("context")
        context_summary = ""
        if isinstance(context, dict) and context:
            context_for_summary = expand_finish_idle_sample_context(context)
            stage_runtime_contract = normalize_finish_stage_runtime_contract(context_for_summary)
            if stage_runtime_contract:
                context_for_summary["stage_runtime_contract"] = dict(stage_runtime_contract)
                for key in STAGE_RUNTIME_FINISH_DIAGNOSTIC_KEYS:
                    if key not in context_for_summary or not has_summary_value(context_for_summary.get(key)):
                        context_for_summary[key] = stage_runtime_contract.get(key)
            preferred_keys = [
                "stage",
                "decision",
                "status",
                "reason_code",
                "trigger_source",
                "next_expected_trigger",
                "selected_run_id",
                "selected_stage_from",
                "selected_stage_to",
                "attempt_id",
                "lease_id",
                "heartbeat_at",
                "progress_seq",
                "lease_status",
                "completion_token",
                "previous_completion_token",
                "elapsed_ms",
                "candidate_counts",
                "candidate_run_count",
                "runnable_count",
                "blocked_reason_counts",
                "gap_bucket",
                "gap_bucket_summary",
                "next_eligible_at",
                "scan_cost_ms",
                "unselected_reason_counts",
                "unselected_reason_summaries",
                "compare_key",
                "input_watermark",
                "handled_watermark",
                "source_latest_ts",
                "consumer_handled_ts",
                "delta_ms",
                "downstream_action",
                "next_poll_hint",
                "blocking_key",
                "representative_runs",
                "blocking_samples",
                "decision_basis",
                "failure_class",
                "summary",
                "repo",
                "last_error",
            ]
            parts = [
                f"{key}={summarize_evidence_context_value(key, context_for_summary.get(key))}"
                for key in preferred_keys
                if has_summary_value(context_for_summary.get(key))
            ]
            if parts:
                context_summary = "; ".join(parts)
            else:
                context_summary = squish_text(json.dumps(context_for_summary, ensure_ascii=False, sort_keys=True), 160)
        evidence.append(
            {
                "ts": str(item.get("ts", "")).strip(),
                "level": str(item.get("level", "")).strip(),
                "message": squish_text(item.get("message", ""), 180),
                "context": context_summary,
            }
        )
    return evidence


def infer_suggestion_category(status: str, events: List[Dict[str, Any]], suggestion: Dict[str, Any]) -> str:
    direct = normalize_choice(suggestion.get("category", ""), SUGGESTION_CATEGORIES, "")
    if direct:
        return direct
    joined = "\n".join(str(item.get("message", "")) for item in events[-20:]).lower()
    if any(token in joined for token in ("timeout", "超时", "stalled", "卡死", "等待", "waiting")):
        return "throughput"
    if any(token in joined for token in ("notion", "report", "sync", "交接", "同步", "mail")):
        return "handoff_quality"
    if any(token in joined for token in ("repair", "restart", "watchdog", "自愈", "回退")):
        return "autonomy"
    if status.lower() in {"failed", "error"} or any(token in joined for token in ("误判", "reprove", "解析", "evidence")):
        return "accuracy"
    return "throughput"


def infer_suggestion_scope(task: str, merged_meta: Dict[str, Any]) -> str:
    stage = str(merged_meta.get("stage", "")).strip()
    if stage:
        return f"优先适用于 {task} 的 {stage} 阶段及其前后衔接处；其它出现同类重复判断或长等待的任务也可复用。"
    return f"优先适用于 {task} 这类长链路任务；其它存在重复判断、判因不清或长等待的任务也可复用。"


def infer_not_applicable(category: str) -> str:
    if category == "throughput":
        return "当当前等待主要由人工审批、外部排队或目标侧限速造成时，不要把正常等待误判为内部低效。"
    if category == "accuracy":
        return "当根因已明确属于目标项目自身缺陷、外部依赖故障或环境异常时，不要把重点错误转成流水线自修。"
    if category == "autonomy":
        return "当缺少可执行证据、阶段边界不清或改动会触碰核心验收标准时，不应直接扩大自动修复。"
    if category == "handoff_quality":
        return "当上游输出字段还不稳定时，不要过早固化下游消费规则。"
    return "当当前阶段信息明显不足、继续优化会放大误判时，应先补观测再推广建议。"


def infer_expected_gain(category: str) -> str:
    if category == "throughput":
        return "减少无效等待、重复扫描和重复判断，缩短平均推进时间。"
    if category == "accuracy":
        return "更早区分目标问题、环境问题和流水线问题，减少误回退与误重试。"
    if category == "autonomy":
        return "让可修的小问题更早自愈，减少人工介入和空转巡检。"
    if category == "handoff_quality":
        return "提高阶段间信息复用率，减少下游重复猜测和二次解析。"
    return "让当前阶段只处理最有价值的信息，降低上下文发散。"


def normalize_suggestion(
    session_path: Path,
    task: str,
    run_id: str,
    status: str,
    merged_meta: Dict[str, Any],
    events: List[Dict[str, Any]],
    suggestion: Dict[str, Any],
) -> Dict[str, Any]:
    headline = squish_text(
        suggestion.get("headline") or suggestion.get("title") or suggestion.get("proposal") or suggestion.get("suggestion"),
        80,
    )
    proposal = squish_text(suggestion.get("proposal") or suggestion.get("suggestion"), 280)
    rationale = squish_text(
        suggestion.get("rationale") or suggestion.get("why_now") or suggestion.get("why_it_improves_efficiency"),
        280,
    )
    category = infer_suggestion_category(status, events, suggestion)
    scope = squish_text(suggestion.get("scope") or infer_suggestion_scope(task, merged_meta), 180)
    not_applicable_when = squish_text(suggestion.get("not_applicable_when") or infer_not_applicable(category), 180)
    expected_gain = squish_text(suggestion.get("expected_gain") or infer_expected_gain(category), 160)
    aggressiveness = normalize_choice(suggestion.get("aggressiveness", ""), SUGGESTION_LEVELS, "medium")
    confidence = normalize_choice(suggestion.get("confidence", ""), SUGGESTION_LEVELS, "medium")
    evidence = build_suggestion_evidence(events)
    supplied_coverage_key, supplied_template_id = normalize_template_keys(
        suggestion.get("coverage_key") or merged_meta.get("coverage_key"),
        suggestion.get("template_id") or merged_meta.get("template_id"),
        mirror=True,
    )
    canonical_families = infer_canonical_coverage_family_aliases(
        task=task,
        session_path=session_path,
        meta=merged_meta,
        suggestion=suggestion,
        evidence=evidence,
    )
    normalized_decision_basis = normalize_finish_decision_basis(merged_meta)
    coverage_key = str(canonical_families.get("coverage_key", "")).strip() or supplied_coverage_key
    template_id = str(canonical_families.get("template_id", "")).strip() or supplied_template_id
    coverage_families = unique_text_list(
        list(canonical_families.get("coverage_families", []))
        + [coverage_key, supplied_coverage_key]
        + (suggestion.get("coverage_families", []) if isinstance(suggestion.get("coverage_families"), list) else [])
        + (merged_meta.get("coverage_families", []) if isinstance(merged_meta.get("coverage_families"), list) else [])
    )
    template_families = unique_text_list(
        list(canonical_families.get("template_families", []))
        + [template_id, supplied_template_id]
        + (suggestion.get("template_families", []) if isinstance(suggestion.get("template_families"), list) else [])
        + (merged_meta.get("template_families", []) if isinstance(merged_meta.get("template_families"), list) else [])
    )
    capability_coverage_aliases = unique_text_list(
        list(canonical_families.get("capability_coverage_aliases", []))
        + (
            suggestion.get("capability_coverage_aliases", [])
            if isinstance(suggestion.get("capability_coverage_aliases"), list)
            else []
        )
        + (
            merged_meta.get("capability_coverage_aliases", [])
            if isinstance(merged_meta.get("capability_coverage_aliases"), list)
            else []
        )
    )
    capability_template_aliases = unique_text_list(
        list(canonical_families.get("capability_template_aliases", []))
        + (
            suggestion.get("capability_template_aliases", [])
            if isinstance(suggestion.get("capability_template_aliases"), list)
            else []
        )
        + (
            merged_meta.get("capability_template_aliases", [])
            if isinstance(merged_meta.get("capability_template_aliases"), list)
            else []
        )
    )
    resolution_coverage_keys = unique_text_list(
        list(canonical_families.get("resolution_coverage_aliases", []))
        + capability_coverage_aliases
        + (
            suggestion.get("resolution_coverage_keys", [])
            if isinstance(suggestion.get("resolution_coverage_keys"), list)
            else []
        )
        + (
            suggestion.get("resolution_coverage_aliases", [])
            if isinstance(suggestion.get("resolution_coverage_aliases"), list)
            else []
        )
        + (
            merged_meta.get("resolution_coverage_keys", [])
            if isinstance(merged_meta.get("resolution_coverage_keys"), list)
            else []
        )
        + (
            merged_meta.get("resolution_coverage_aliases", [])
            if isinstance(merged_meta.get("resolution_coverage_aliases"), list)
            else []
        )
        + [coverage_key, supplied_coverage_key]
    )
    resolution_template_ids = unique_text_list(
        list(canonical_families.get("resolution_template_aliases", []))
        + capability_template_aliases
        + (
            suggestion.get("resolution_template_ids", [])
            if isinstance(suggestion.get("resolution_template_ids"), list)
            else []
        )
        + (
            suggestion.get("resolution_template_aliases", [])
            if isinstance(suggestion.get("resolution_template_aliases"), list)
            else []
        )
        + (
            merged_meta.get("resolution_template_ids", [])
            if isinstance(merged_meta.get("resolution_template_ids"), list)
            else []
        )
        + (
            merged_meta.get("resolution_template_aliases", [])
            if isinstance(merged_meta.get("resolution_template_aliases"), list)
            else []
        )
        + [template_id, supplied_template_id]
        + ([fallback_template_id(coverage_key)] if coverage_key else [])
    )
    fingerprint_seed = json.dumps(
        {
            "category": category,
            "proposal": proposal,
            "scope": scope,
            "not_applicable_when": not_applicable_when,
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    fingerprint = hashlib.sha256(fingerprint_seed.encode("utf-8")).hexdigest()[:16]
    return {
        "schema_version": SUGGESTION_SCHEMA_VERSION,
        "headline": headline,
        "suggestion": proposal,
        "proposal": proposal,
        "rationale": rationale,
        "category": category,
        "scope": scope,
        "not_applicable_when": not_applicable_when,
        "expected_gain": expected_gain,
        "aggressiveness": aggressiveness,
        "confidence": confidence,
        "coverage_key": coverage_key,
        "template_id": template_id,
        "coverage_families": coverage_families,
        "template_families": template_families,
        "capability_coverage_aliases": capability_coverage_aliases,
        "capability_template_aliases": capability_template_aliases,
        "resolution_coverage_keys": resolution_coverage_keys,
        "resolution_template_ids": resolution_template_ids,
        "firsthand": True,
        "source": str(suggestion.get("source", "")).strip() or "fallback",
        "fingerprint": fingerprint,
        "source_task": task,
        "source_run_id": run_id,
        "source_stage": str(merged_meta.get("stage", "")).strip(),
        "source_status": str(status or "").strip(),
        "source_repo": str(merged_meta.get("repo", "")).strip(),
        "source_created_run_id": str(merged_meta.get("created_run_id", "")).strip(),
        "source_start_stage": str(merged_meta.get("start_stage", "")).strip(),
        "source_entrypoint_mode": str(merged_meta.get("entrypoint_mode", "")).strip(),
        "source_expected_next_stage": str(merged_meta.get("expected_next_stage", "")).strip(),
        "source_trigger_reason": str(merged_meta.get("trigger_reason", "")).strip(),
        "source_parent_run_id": str(merged_meta.get("parent_run_id", "")).strip(),
        "source_lineage_mode": str(merged_meta.get("lineage_mode", "")).strip(),
        "source_lineage_bridge_coverage_key": str(merged_meta.get("lineage_bridge_coverage_key", "")).strip(),
        "source_lineage_bridge_template_id": str(merged_meta.get("lineage_bridge_template_id", "")).strip(),
        "source_compatibility_mode": str(merged_meta.get("compatibility_mode", "")).strip(),
        "source_decision": str(normalized_decision_basis.get("decision") or merged_meta.get("decision") or "").strip().lower(),
        "source_reason_code": str(normalized_decision_basis.get("reason_code") or merged_meta.get("reason_code") or "").strip(),
        "source_snapshot_kind": str(merged_meta.get("snapshot_kind", "")).strip(),
        "source_compare_key": str(merged_meta.get("compare_key", "")).strip(),
        "source_compared_values": dict(merged_meta.get("compared_values", {}))
        if isinstance(merged_meta.get("compared_values"), dict)
        else {},
        "source_input_watermark": squish_text(merged_meta.get("input_watermark", ""), 120),
        "source_handled_watermark": squish_text(merged_meta.get("handled_watermark", ""), 120),
        "source_next_expected_trigger": squish_text(merged_meta.get("next_expected_trigger", ""), 120),
        "source_wake_source": str(
            merged_meta.get("wake_source")
            or (merged_meta.get("wake_contract") or {}).get("wake_source")
            or ""
        ).strip(),
        "source_recommended_sleep_ms": merged_meta.get("recommended_sleep_ms"),
        "source_resume_token": str(
            merged_meta.get("resume_token")
            or (merged_meta.get("wake_contract") or {}).get("resume_token")
            or ""
        ).strip(),
        "source_next_expected_event_ts": str(
            merged_meta.get("next_expected_event_ts")
            or (merged_meta.get("wake_contract") or {}).get("next_expected_event_ts")
            or ""
        ).strip(),
        "source_skip_reason_family": str(merged_meta.get("skip_reason_family", "")).strip(),
        "source_lock_state": str(merged_meta.get("lock_state", "")).strip(),
        "source_lock_owner_task": str(merged_meta.get("lock_owner_task", "")).strip(),
        "source_lock_owner_pid": merged_meta.get("lock_owner_pid"),
        "source_lock_owner_run_id": str(merged_meta.get("lock_owner_run_id", "")).strip(),
        "source_lock_stage": str(merged_meta.get("lock_stage", "")).strip(),
        "source_lock_file_path": str(merged_meta.get("lock_file_path", "")).strip(),
        "source_lock_file_mtime": str(merged_meta.get("lock_file_mtime", "")).strip(),
        "source_apply_now_count": merged_meta.get("apply_now_count"),
        "source_deferred_count": merged_meta.get("deferred_count"),
        "source_mark_covered_action_count": merged_meta.get("mark_covered_action_count"),
        "source_code_action_count": merged_meta.get("code_action_count"),
        "source_code_action_applied_count": merged_meta.get("code_action_applied_count"),
        "source_code_action_skipped_count": merged_meta.get("code_action_skipped_count"),
        "source_applied_updates": merged_meta.get("applied_updates"),
        "source_reconciled_updates": merged_meta.get("reconciled_updates"),
        "source_code_change_count": merged_meta.get("code_change_count"),
        "source_noop_reason_code": str(
            merged_meta.get("noop_reason_code") or normalized_decision_basis.get("noop_reason_code") or ""
        ).strip(),
        "source_representative_runs": extract_finish_idle_sample_list(merged_meta, "representative_runs"),
        "source_blocking_samples": extract_finish_idle_sample_list(merged_meta, "blocking_samples"),
        "source_decision_basis": normalized_decision_basis,
        "source_failure_class": str(merged_meta.get("failure_class", "")).strip(),
        "source_failure_family": str(merged_meta.get("failure_family", "")).strip(),
        "source_dependency_name": str(merged_meta.get("dependency_name", "")).strip(),
        "source_http_status": str(merged_meta.get("http_status", "")).strip(),
        "source_retry_after_seconds": merged_meta.get("retry_after_seconds"),
        "source_retry_after_raw": str(merged_meta.get("retry_after_raw", "")).strip(),
        "source_backoff_seconds": merged_meta.get("backoff_seconds"),
        "source_watchdog_repair_policy": str(merged_meta.get("watchdog_repair_policy", "")).strip(),
        "source_timeout_seconds": merged_meta.get("timeout_seconds"),
        "source_exit_code": merged_meta.get("exit_code"),
        "source_last_message_present": bool(merged_meta.get("last_message_present", False)),
        "source_json_valid": bool(merged_meta.get("json_valid", False)),
        "source_codex_model": str(merged_meta.get("codex_model", "")).strip(),
        "source_stdout_tail": squish_text(merged_meta.get("stdout_tail", ""), 280),
        "source_stderr_tail": squish_text(merged_meta.get("stderr_tail", ""), 280),
        "summary": squish_text(merged_meta.get("summary", ""), 180),
        "session_path": str(session_path),
        "evidence": evidence,
    }


def is_actionable_suggestion(record: Dict[str, Any]) -> bool:
    source = str(record.get("source", "")).strip().lower()
    headline = squish_text(record.get("headline", ""), 160)
    proposal = squish_text(record.get("suggestion", "") or record.get("proposal", ""), 240)
    generic_pairs = {
        (
            "保留当前主流程，继续压缩重复判断",
            "下一步优先减少重复扫描和重复验证，把关键判断结果结构化复用给后续步骤，提升整体效率与一致性。",
        ),
        (
            "先缩小失败定位面",
            "优先补能区分输入问题、目标项目问题、流水线逻辑问题的判因日志，再决定是否增加重试或自愈动作。",
        ),
        (
            "补更多阶段内进度点",
            "在长耗时步骤中继续细化里程碑式进度日志，让慢任务和真卡死更早区分，减少无效等待。",
        ),
    }
    if (headline, proposal) in generic_pairs:
        return False
    if source == "fallback" and len(proposal) < 40:
        return False
    return True


def publish_suggestion_feed(session_path: Path, suggestion: Dict[str, Any]) -> None:
    feed_path = suggestion_feed_path()
    feed_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": now_iso(),
        "session_path": str(session_path),
        "fingerprint": suggestion.get("fingerprint", ""),
        "task": suggestion.get("source_task", ""),
        "run_id": suggestion.get("source_run_id", ""),
        "stage": suggestion.get("source_stage", ""),
        "status": suggestion.get("source_status", ""),
        "repo": suggestion.get("source_repo", ""),
        "reason_code": suggestion.get("source_reason_code", ""),
        "failure_class": suggestion.get("source_failure_class", ""),
        "timeout_seconds": suggestion.get("source_timeout_seconds"),
        "exit_code": suggestion.get("source_exit_code"),
        "last_message_present": suggestion.get("source_last_message_present", False),
        "json_valid": suggestion.get("source_json_valid", False),
        "codex_model": suggestion.get("source_codex_model", ""),
        "coverage_key": suggestion.get("coverage_key", ""),
        "template_id": suggestion.get("template_id", ""),
        "stdout_tail": suggestion.get("source_stdout_tail", ""),
        "stderr_tail": suggestion.get("source_stderr_tail", ""),
        "category": suggestion.get("category", ""),
        "aggressiveness": suggestion.get("aggressiveness", ""),
        "confidence": suggestion.get("confidence", ""),
        "headline": suggestion.get("headline", ""),
        "suggestion": suggestion.get("suggestion", ""),
        "record": suggestion,
    }
    with feed_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    if os.environ.get("OPENCLAW_SKIP_BOARD_REFRESH", "").strip() == "1":
        return
    try:
        write_suggestion_board(active_time=now_utc())
    except Exception:
        pass


def load_suggestion_feed(window_days: int = 30, active_time: Optional[dt.datetime] = None) -> List[Dict[str, Any]]:
    cutoff = (active_time or now_utc()) - dt.timedelta(days=max(1, window_days))
    root = log_root() / "_suggestions"
    if not root.exists():
        return []
    entries: List[Dict[str, Any]] = []
    for path in sorted(root.rglob("suggestions-*.jsonl")):
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                item = json.loads(line)
            except Exception:
                continue
            if not isinstance(item, dict):
                continue
            item_ts = parse_event_ts(item.get("ts"))
            if item_ts and item_ts < cutoff:
                continue
            entries.append(item)
    return entries


def codex_failure_meta(extra_meta: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(extra_meta, dict) or not extra_meta:
        return {}
    base = extra_meta.get("codex_failure_envelope") if isinstance(extra_meta.get("codex_failure_envelope"), dict) else {}
    merged_source = dict(base)
    merged_source.update(extra_meta)
    result: Dict[str, Any] = {}
    text_keys = (
        "repo",
        "stage",
        "reason_code",
        "failure_reason",
        "failure_class",
        "failure_family",
        "dependency_name",
        "http_status",
        "retry_after_raw",
        "watchdog_repair_policy",
        "local_verdict",
        "next_action",
        "critical_artifact_path",
        "failure_signature",
        "codex_model",
        "stdout_tail",
        "stderr_tail",
    )
    scalar_keys = (
        "timeout_seconds",
        "exit_code",
        "last_message_present",
        "json_valid",
        "retry_after_seconds",
        "backoff_seconds",
        "repairable",
    )
    for key in text_keys:
        value = squish_text(merged_source.get(key, ""), 280)
        if value:
            result[key] = value
    for key in scalar_keys:
        if key in merged_source:
            result[key] = merged_source.get(key)
    return result

def has_self_iterate_execute_noop_signal(
    extra_meta: Optional[Dict[str, Any]],
    basis: Optional[Dict[str, Any]] = None,
) -> bool:
    if not isinstance(extra_meta, dict):
        return False
    normalized_basis = basis if isinstance(basis, dict) else {}
    decision_contract = (
        extra_meta.get("self_iterate_execute_decision_contract")
        if isinstance(extra_meta.get("self_iterate_execute_decision_contract"), dict)
        else {}
    )
    snapshot_kind = str(extra_meta.get("snapshot_kind", "")).strip().lower()
    if snapshot_kind == "self_iterate_execute":
        return True
    if decision_contract:
        return True
    if any(key in extra_meta for key in SELF_ITERATE_EXECUTE_DECISION_BASIS_KEYS):
        return True
    if any(key in normalized_basis for key in SELF_ITERATE_EXECUTE_DECISION_BASIS_KEYS):
        return True
    if "skipped_reason_counts" in extra_meta or "skipped_reason_counts" in normalized_basis:
        return True
    if any(key in extra_meta for key in ("apply_now", "deferred", "code_changes", "reconcile_summary")):
        return True
    return False


def infer_self_iterate_code_action_reason_code(value: Any) -> str:
    if not isinstance(value, dict):
        return ""
    reason_code = str(value.get("reason_code", "") or "").strip()
    if reason_code:
        return reason_code
    decision_reason = str(value.get("decision_reason", "") or "").strip()
    noop_reason_code = str(value.get("noop_reason_code", "") or "").strip()
    known_reason_codes = (
        SELF_ITERATE_EXECUTE_NOOP_REASON_CODES
        | DEFERRED_DECISION_REASON_CODES
        | SKIPPED_DECISION_REASON_CODES
        | {"builtin_patch_already_present", "builtin_patch_no_match"}
    )
    for candidate in (noop_reason_code, decision_reason):
        if not candidate:
            continue
        if candidate in known_reason_codes or candidate.startswith(("codex_", "builtin_patch_", "tick_lock_")):
            return candidate
    return ""


def normalize_self_iterate_code_action_decision(value: Any, *, reason_code: Any = "") -> str:
    decision = str(value or "").strip().lower()
    if decision in STRUCTURED_DECISION_VALUES:
        return decision
    normalized_reason_code = str(reason_code or "").strip()
    if normalized_reason_code in DEFERRED_DECISION_REASON_CODES:
        return "deferred"
    if normalized_reason_code in SELF_ITERATE_EXECUTE_NOOP_REASON_CODES:
        return "noop"
    if normalized_reason_code in SKIPPED_DECISION_REASON_CODES:
        return "skipped"
    if normalized_reason_code in {"builtin_patch_already_present", "builtin_patch_no_match"}:
        return "skipped"
    return "skipped" if normalized_reason_code else ""


def backfill_self_iterate_execute_decision_basis(
    extra_meta: Optional[Dict[str, Any]],
    basis: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    normalized_basis = dict(basis) if isinstance(basis, dict) else {}
    if not isinstance(extra_meta, dict):
        return normalized_basis

    def _missing(key: str) -> bool:
        return key not in normalized_basis or normalized_basis.get(key) in ("", None, {}, [])

    def _set_if_missing(key: str, value: Any) -> None:
        if value is None:
            return
        if _missing(key):
            normalized_basis[key] = value

    def _int_or_none(value: Any) -> Optional[int]:
        if value in ("", None):
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    decision_contract = (
        extra_meta.get("self_iterate_execute_decision_contract")
        if isinstance(extra_meta.get("self_iterate_execute_decision_contract"), dict)
        else {}
    )
    contract_basis = (
        decision_contract.get("decision_basis")
        if isinstance(decision_contract.get("decision_basis"), dict)
        else {}
    )
    for key in SELF_ITERATE_EXECUTE_DECISION_BASIS_OPTIONAL_KEYS:
        contract_basis_value = contract_basis.get(key)
        if contract_basis_value not in ("", None, {}, []):
            _set_if_missing(key, contract_basis_value)
    for key in SELF_ITERATE_EXECUTE_DECISION_BASIS_OPTIONAL_KEYS:
        if key == "decision_basis" or key not in decision_contract:
            continue
        contract_value = decision_contract.get(key)
        if key in SELF_ITERATE_EXECUTE_DECISION_BASIS_KEYS:
            explicit_count = _int_or_none(contract_value)
            if explicit_count is not None:
                _set_if_missing(key, explicit_count)
            continue
        if contract_value not in ("", None, {}, []):
            _set_if_missing(key, contract_value)

    apply_now = extra_meta.get("apply_now") if isinstance(extra_meta.get("apply_now"), list) else None
    deferred = extra_meta.get("deferred") if isinstance(extra_meta.get("deferred"), list) else None
    code_changes = extra_meta.get("code_changes") if isinstance(extra_meta.get("code_changes"), list) else None
    reconcile_summary = extra_meta.get("reconcile_summary") if isinstance(extra_meta.get("reconcile_summary"), dict) else {}

    for key in SELF_ITERATE_EXECUTE_DECISION_BASIS_KEYS:
        explicit_count = _int_or_none(extra_meta.get(key))
        if explicit_count is not None:
            _set_if_missing(key, explicit_count)

    if apply_now is not None:
        _set_if_missing("apply_now_count", len(apply_now))
        _set_if_missing(
            "mark_covered_action_count",
            len(
                [
                    item
                    for item in apply_now
                    if isinstance(item, dict) and str(item.get("action_type", "")).strip() == "mark_covered"
                ]
            ),
        )
    if deferred is not None:
        _set_if_missing("deferred_count", len(deferred))

    if code_changes is not None:
        code_actions = []
        for item in code_changes:
            if not isinstance(item, dict):
                continue
            action_type = str(item.get("action_type", "")).strip()
            if action_type in {"code_change", "instrumentation", "add_stage"}:
                code_actions.append(item)
                continue
            if action_type:
                continue
            if any(
                key in item
                for key in ("changed_files", "applied", "tests_or_checks", "compatibility_notes", "reason_code", "failure_reason")
            ):
                code_actions.append(item)
        applied_code_actions = [item for item in code_actions if bool(item.get("applied"))]
        skipped_code_actions = [item for item in code_actions if not bool(item.get("applied"))]
        _set_if_missing("code_action_count", len(code_actions))
        _set_if_missing("code_action_applied_count", len(applied_code_actions))
        _set_if_missing("code_action_skipped_count", len(skipped_code_actions))
        _set_if_missing("code_change_count", len(applied_code_actions))
        if _missing("skipped_reason_counts") and skipped_code_actions:
            skipped_reason_counts: Dict[str, int] = {}
            for item in skipped_code_actions:
                reason_code = infer_self_iterate_code_action_reason_code(item) or "unclassified"
                skipped_reason_counts[reason_code] = int(skipped_reason_counts.get(reason_code, 0) or 0) + 1
            normalized_basis["skipped_reason_counts"] = dict(sorted(skipped_reason_counts.items()))
        if _missing("code_action_decision_counts") and code_actions:
            decision_counts: Dict[str, int] = {}
            if applied_code_actions:
                decision_counts["applied"] = len(applied_code_actions)
            for item in skipped_code_actions:
                normalized_decision = normalize_self_iterate_code_action_decision(
                    item.get("decision", "") or item.get("outcome", ""),
                    reason_code=infer_self_iterate_code_action_reason_code(item),
                )
                if not normalized_decision:
                    continue
                decision_counts[normalized_decision] = int(decision_counts.get(normalized_decision, 0) or 0) + 1
            if decision_counts:
                normalized_basis["code_action_decision_counts"] = dict(sorted(decision_counts.items()))
        if _missing("code_action_deferred_count"):
            raw_decision_counts = normalized_basis.get("code_action_decision_counts")
            if isinstance(raw_decision_counts, dict):
                normalized_basis["code_action_deferred_count"] = int(raw_decision_counts.get("deferred", 0) or 0)
        if _missing("skipped_action_titles") and skipped_code_actions:
            skipped_titles = unique_text_list(
                [str(item.get("title", "")).strip() for item in skipped_code_actions if str(item.get("title", "")).strip()]
            )[:5]
            if skipped_titles:
                normalized_basis["skipped_action_titles"] = skipped_titles

    if _missing("reconciled_updates"):
        reconciled_count = _int_or_none(reconcile_summary.get("reconciled_count"))
        if reconciled_count is None and isinstance(reconcile_summary.get("reconciled_fingerprints"), list):
            reconciled_count = len(
                [str(item).strip() for item in reconcile_summary.get("reconciled_fingerprints", []) if str(item).strip()]
            )
        if reconciled_count is not None:
            normalized_basis["reconciled_updates"] = reconciled_count
    if _missing("reconciled_fingerprints") and isinstance(reconcile_summary.get("reconciled_fingerprints"), list):
        reconciled_fingerprints = unique_text_list(
            [str(item).strip() for item in reconcile_summary.get("reconciled_fingerprints", []) if str(item).strip()]
        )
        if reconciled_fingerprints:
            normalized_basis["reconciled_fingerprints"] = reconciled_fingerprints

    if _missing("apply_now_count"):
        code_action_count = _int_or_none(normalized_basis.get("code_action_count"))
        mark_covered_action_count = _int_or_none(normalized_basis.get("mark_covered_action_count"))
        derived_apply_now = sum(value for value in (code_action_count, mark_covered_action_count) if value is not None)
        if derived_apply_now > 0:
            normalized_basis["apply_now_count"] = derived_apply_now

    code_action_count = _int_or_none(normalized_basis.get("code_action_count"))
    code_action_applied_count = _int_or_none(normalized_basis.get("code_action_applied_count"))
    if _missing("code_action_applied_count") and code_action_count is not None:
        normalized_basis["code_action_applied_count"] = 0
        code_action_applied_count = 0
    if _missing("code_action_skipped_count") and code_action_count is not None and code_action_applied_count is not None:
        normalized_basis["code_action_skipped_count"] = max(code_action_count - code_action_applied_count, 0)
    if _missing("code_change_count") and code_action_applied_count is not None:
        normalized_basis["code_change_count"] = max(code_action_applied_count, 0)

    if has_self_iterate_execute_noop_signal(extra_meta, normalized_basis):
        for key in SELF_ITERATE_EXECUTE_DECISION_BASIS_KEYS:
            if _missing(key):
                normalized_basis[key] = 0

    return normalized_basis


def infer_self_iterate_execute_noop_reason(
    extra_meta: Optional[Dict[str, Any]],
    basis: Optional[Dict[str, Any]] = None,
) -> str:
    if not isinstance(extra_meta, dict):
        return ""
    normalized_basis = backfill_self_iterate_execute_decision_basis(extra_meta, basis)
    if not has_self_iterate_execute_noop_signal(extra_meta, normalized_basis):
        return ""

    def _int_value(key: str) -> int:
        raw = normalized_basis.get(key)
        if raw in ("", None):
            raw = extra_meta.get(key)
        try:
            return int(raw or 0)
        except (TypeError, ValueError):
            return 0

    raw_skipped_reason_counts = normalized_basis.get("skipped_reason_counts")
    if not isinstance(raw_skipped_reason_counts, dict):
        raw_skipped_reason_counts = extra_meta.get("skipped_reason_counts")
    skipped_reason_counts = raw_skipped_reason_counts if isinstance(raw_skipped_reason_counts, dict) else {}
    raw_code_action_decision_counts = normalized_basis.get("code_action_decision_counts")
    if not isinstance(raw_code_action_decision_counts, dict):
        raw_code_action_decision_counts = extra_meta.get("code_action_decision_counts")
    code_action_decision_counts = (
        raw_code_action_decision_counts if isinstance(raw_code_action_decision_counts, dict) else {}
    )

    applied_updates = _int_value("applied_updates")
    reconciled_updates = _int_value("reconciled_updates")
    code_change_count = _int_value("code_change_count")
    apply_now_count = _int_value("apply_now_count")
    deferred_count = _int_value("deferred_count")
    mark_covered_action_count = _int_value("mark_covered_action_count")
    code_action_count = _int_value("code_action_count")
    code_action_applied_count = _int_value("code_action_applied_count")
    code_action_deferred_count = _int_value("code_action_deferred_count")
    if code_action_deferred_count <= 0 and code_action_decision_counts:
        try:
            code_action_deferred_count = int(code_action_decision_counts.get("deferred", 0) or 0)
        except (TypeError, ValueError):
            code_action_deferred_count = 0

    if applied_updates == 0 and code_change_count == 0 and reconciled_updates > 0:
        return "mapping_only_reconcile"
    if apply_now_count == 0 and code_action_count == 0 and mark_covered_action_count == 0:
        return "all_actions_deferred" if deferred_count > 0 else "no_applicable_updates"
    if applied_updates == 0 and reconciled_updates == 0 and code_action_count > 0 and code_action_applied_count == 0:
        skipped_reason_keys = [
            str(key).strip()
            for key in skipped_reason_counts
            if str(key).strip() and str(key).strip() != "unclassified"
        ]
        if skipped_reason_keys and all(
            key in {"builtin_patch_already_present", "builtin_patch_no_match"} for key in skipped_reason_keys
        ):
            return "builtin_fallback_nochange"
        if skipped_reason_keys and len(set(skipped_reason_keys)) == 1 and skipped_reason_keys[0] in SELF_ITERATE_EXECUTE_NOOP_REASON_CODES:
            return skipped_reason_keys[0]
        if code_action_deferred_count > 0 and code_action_deferred_count == code_action_count:
            return "all_actions_deferred"
        if skipped_reason_keys and all(key in DEFERRED_DECISION_REASON_CODES for key in skipped_reason_keys):
            return "all_actions_deferred"
        return "all_actions_skipped"
    if applied_updates == 0 and reconciled_updates == 0 and code_change_count == 0:
        return "no_applicable_updates"
    return ""


def should_prefer_self_iterate_execute_noop_decision(
    extra_meta: Optional[Dict[str, Any]],
    basis: Optional[Dict[str, Any]] = None,
    reason_code: str = "",
) -> bool:
    if not isinstance(extra_meta, dict):
        return False
    normalized_basis = backfill_self_iterate_execute_decision_basis(extra_meta, basis)
    normalized_reason_code = str(
        reason_code or infer_self_iterate_execute_noop_reason(extra_meta, normalized_basis) or ""
    ).strip()
    return bool(
        normalized_reason_code in SELF_ITERATE_EXECUTE_NOOP_REASON_CODES
        and has_self_iterate_execute_noop_signal(extra_meta, normalized_basis)
    )


def normalize_finish_decision_basis(extra_meta: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(extra_meta, dict) or not extra_meta:
        return {}
    execute_contract = normalize_self_iterate_execute_decision_contract(
        extra_meta.get("self_iterate_execute_decision_contract"),
        extra_meta,
    )
    execute_basis = backfill_self_iterate_execute_decision_basis(
        extra_meta,
        dict(execute_contract.get("decision_basis", {})) if isinstance(execute_contract.get("decision_basis"), dict) else {},
    )
    basis = backfill_self_iterate_execute_decision_basis(
        extra_meta,
        dict(extra_meta.get("decision_basis", {})) if isinstance(extra_meta.get("decision_basis"), dict) else {},
    )
    if execute_basis:
        merged_basis = dict(execute_basis)
        merged_basis.update(basis)
        basis = merged_basis
    report_contract = normalize_self_iterate_report_decision_contract(
        extra_meta.get("self_iterate_report_decision_contract"),
        extra_meta,
    )
    report_basis = dict(report_contract.get("decision_basis", {})) if isinstance(report_contract.get("decision_basis"), dict) else {}
    if report_basis:
        merged_basis = dict(report_basis)
        merged_basis.update(basis)
        basis = merged_basis
    has_execute_signal = bool(
        execute_contract
        or
        has_self_iterate_execute_noop_signal(extra_meta, basis)
        or any(key in extra_meta for key in ("noop_reason_code",))
        or any(key in basis for key in ("noop_reason_code",))
    )
    has_report_signal = bool(report_contract)
    if not basis and not has_execute_signal and not has_report_signal:
        return {}

    decision = str(basis.get("decision") or extra_meta.get("decision") or "").strip().lower()
    if decision:
        basis["decision"] = decision
    outcome = str(basis.get("outcome") or extra_meta.get("outcome") or "").strip().lower()
    if outcome:
        basis["outcome"] = outcome
    inferred_noop_reason = infer_self_iterate_execute_noop_reason(extra_meta, basis)
    noop_reason_code = str(
        basis.get("noop_reason_code")
        or extra_meta.get("noop_reason_code")
        or inferred_noop_reason
        or ""
    ).strip()
    explicit_reason_code = str(basis.get("reason_code") or extra_meta.get("reason_code") or "").strip()
    if inferred_noop_reason and explicit_reason_code and not explicit_reason_code.startswith(("codex_", "builtin_patch_")):
        reason_code = inferred_noop_reason
    else:
        reason_code = str(explicit_reason_code or noop_reason_code or "").strip()
    if reason_code:
        basis["reason_code"] = reason_code
    prefer_execute_noop = should_prefer_self_iterate_execute_noop_decision(
        extra_meta,
        basis,
        reason_code=reason_code or inferred_noop_reason,
    )
    decision_reason = str(
        basis.get("decision_reason")
        or extra_meta.get("decision_reason")
        or reason_code
        or ""
    ).strip()
    if decision_reason:
        basis["decision_reason"] = decision_reason
    if noop_reason_code:
        basis["noop_reason_code"] = noop_reason_code
    if prefer_execute_noop:
        basis["decision"] = "noop"
        basis["outcome"] = "noop"
        if reason_code:
            basis["noop_reason_code"] = reason_code
    elif reason_code in SELF_ITERATE_EXECUTE_NOOP_REASON_CODES:
        basis.setdefault("decision", "noop")
        basis.setdefault("outcome", "noop")
        basis.setdefault("noop_reason_code", reason_code)
    if has_execute_signal:
        for key in SELF_ITERATE_EXECUTE_DECISION_BASIS_KEYS:
            if key not in basis and key in extra_meta:
                basis[key] = extra_meta.get(key)
        basis = backfill_self_iterate_execute_decision_basis(extra_meta, basis)
        for key in ("skipped_reason_counts", "skipped_action_titles", "reconciled_fingerprints"):
            if key not in basis and isinstance(extra_meta.get(key), (dict, list)):
                basis[key] = extra_meta.get(key)
    if has_report_signal:
        for key in SELF_ITERATE_REPORT_DECISION_BASIS_KEYS:
            if key in basis:
                continue
            if key in report_basis:
                basis[key] = report_basis.get(key)
                continue
            if key in report_contract:
                basis[key] = report_contract.get(key)
    return basis


def finish_event_meta(extra_meta: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(extra_meta, dict) or not extra_meta:
        return {}
    result: Dict[str, Any] = {}
    self_iterate_execute_decision_contract = normalize_self_iterate_execute_decision_contract(
        extra_meta.get("self_iterate_execute_decision_contract"),
        extra_meta,
    )
    self_iterate_report_decision_contract = normalize_self_iterate_report_decision_contract(
        extra_meta.get("self_iterate_report_decision_contract"),
        extra_meta,
    )
    watchdog_lock_wait_receipt = (
        dict(extra_meta.get("watchdog_lock_wait_receipt"))
        if isinstance(extra_meta.get("watchdog_lock_wait_receipt"), dict)
        else None
    )
    if watchdog_lock_wait_receipt is not None:
        watchdog_lock_wait_receipt["coverage_key"] = first_nonempty_text(
            watchdog_lock_wait_receipt.get("coverage_key"),
            WATCHDOG_LOCK_WAIT_CONTEXT_COVERAGE_FAMILIES[0],
        )
        watchdog_lock_wait_receipt["template_id"] = first_nonempty_text(
            watchdog_lock_wait_receipt.get("template_id"),
            WATCHDOG_LOCK_WAIT_CONTEXT_TEMPLATE_FAMILIES[0],
        )
        watchdog_lock_wait_receipt["resolution_coverage_aliases"] = unique_text_list(
            normalize_resolution_alias_list(
                watchdog_lock_wait_receipt.get("resolution_coverage_aliases", []),
                kind="coverage_key",
            )
            + list(WATCHDOG_LOCK_WAIT_CONTEXT_COVERAGE_FAMILIES)
        )
        watchdog_lock_wait_receipt["resolution_template_aliases"] = unique_text_list(
            normalize_resolution_alias_list(
                watchdog_lock_wait_receipt.get("resolution_template_aliases", []),
                kind="template_id",
            )
            + list(WATCHDOG_LOCK_WAIT_CONTEXT_TEMPLATE_FAMILIES)
        )
    pipeline_repair_receipt = (
        dict(extra_meta.get("pipeline_repair_receipt"))
        if isinstance(extra_meta.get("pipeline_repair_receipt"), dict)
        else None
    )
    if pipeline_repair_receipt is not None:
        pipeline_repair_receipt["coverage_key"] = first_nonempty_text(
            pipeline_repair_receipt.get("coverage_key"),
            WATCHDOG_PIPELINE_REPAIR_RECEIPT_COVERAGE_FAMILIES[0],
        )
        pipeline_repair_receipt["template_id"] = first_nonempty_text(
            pipeline_repair_receipt.get("template_id"),
            WATCHDOG_PIPELINE_REPAIR_RECEIPT_TEMPLATE_FAMILIES[0],
        )
        pipeline_repair_receipt["resolution_coverage_aliases"] = unique_text_list(
            normalize_resolution_alias_list(
                pipeline_repair_receipt.get("resolution_coverage_aliases", []),
                kind="coverage_key",
            )
            + list(WATCHDOG_PIPELINE_REPAIR_RECEIPT_COVERAGE_FAMILIES)
        )
        pipeline_repair_receipt["resolution_template_aliases"] = unique_text_list(
            normalize_resolution_alias_list(
                pipeline_repair_receipt.get("resolution_template_aliases", []),
                kind="template_id",
            )
            + list(WATCHDOG_PIPELINE_REPAIR_RECEIPT_TEMPLATE_FAMILIES)
        )
    comparison_keys = (
        "compare_key",
        "compared_values",
        "input_watermark",
        "handled_watermark",
        "source_latest_ts",
        "consumer_handled_ts",
        "delta_ms",
        "downstream_action",
        "next_poll_hint",
    )
    for key in (
        "snapshot_kind",
        "decision",
        "decision_reason",
        "reason_code",
        "trigger_source",
        "handoff_token",
        "source_cursor",
        "handled_cursor",
        "noop_reason_code",
        "input_watermark",
        "handled_watermark",
        "outcome",
        "skip_reason_family",
        "lock_state",
        "lock_owner_task",
        "lock_owner_pid",
        "lock_run_id",
        "lock_owner_run_id",
        "lock_stage",
        "lock_heartbeat_at",
        "lock_acquired_at",
        "lock_file_path",
        "lock_file_mtime",
        "lock_owner_session_path",
        "lock_owner_session_mtime",
        "owner_heartbeat_age_ms",
        "owner_latest_event_message",
        "owner_inference_source",
        "created_run_id",
        "source_repo",
        "start_stage",
        "entrypoint_mode",
        "expected_next_stage",
        "trigger_reason",
        "idempotency_key",
        "compatibility_mode",
        "self_iterate_start_contract_path",
        "startup_contract_path",
        "parent_run_id",
        "lineage_parent_run_id",
        "lineage_mode",
        "lineage_bridge_coverage_key",
        "lineage_bridge_template_id",
        "candidate_run_count",
        "candidate_counts",
        "runnable_count",
        "blocked_reason_counts",
        "scan_cost_ms",
        "next_eligible_at",
        "selected_run_id",
        "selected_stage_from",
        "selected_stage_to",
        "attempt_id",
        "lease_id",
        "heartbeat_at",
        "progress_seq",
        "lease_status",
        "completion_token",
        "previous_completion_token",
        "elapsed_ms",
        "unselected_candidate_count",
        "unselected_candidate_counts",
        "unselected_reason_counts",
        "unselected_run_id_samples",
        "compare_key",
        "compared_values",
        "source_latest_ts",
        "consumer_handled_ts",
        "delta_ms",
        "downstream_action",
        "next_poll_hint",
        "next_check_hint",
        "next_retry_run_id",
        "blocking_key",
        "next_expected_trigger",
        "wake_source",
        "recommended_sleep_ms",
        "resume_token",
        "next_expected_event_ts",
        "review_path",
        "plan_path",
        "execute_path",
        "artifact_sources",
        "canonical_artifact_sources",
        "contract_evidence",
        "apply_now_count",
        "deferred_count",
        "mark_covered_action_count",
        "code_action_count",
        "code_action_applied_count",
        "code_action_skipped_count",
        "code_action_deferred_count",
        "code_action_decision_counts",
        "applied_updates",
        "reconciled_updates",
        "code_change_count",
        "reconcile_summary",
        "skipped_reason_counts",
        "skipped_action_titles",
        "reconciled_fingerprints",
        "brief_path",
        "report_path",
        "generated_at",
        "board_path",
        "payload_path",
        "board_generated_at",
        "watermark_source",
        "board_watermark",
        "input_watermark",
        "previous_generated_at",
        "previous_board_generated_at",
        "previous_payload_path",
        "previous_board_watermark",
        "previous_board_path",
        "previous_input_watermark",
        "review_input_source",
        "input_baseline",
        "group_count",
        "covered_group_count",
        "open_group_count",
        "actionable_group_count",
        "low_signal_group_count",
        "watchdog_lock_wait_receipt",
        "cancel_terminal_snapshot",
    ):
        if key in extra_meta:
            if key == "watchdog_lock_wait_receipt" and watchdog_lock_wait_receipt is not None:
                result[key] = watchdog_lock_wait_receipt
            else:
                result[key] = extra_meta.get(key)
    if pipeline_repair_receipt is not None:
        result["pipeline_repair_receipt"] = pipeline_repair_receipt
    if self_iterate_execute_decision_contract:
        result["self_iterate_execute_decision_contract"] = dict(self_iterate_execute_decision_contract)
        for key, value in self_iterate_execute_decision_contract.items():
            if key == "decision_basis":
                continue
            current = result.get(key)
            if key not in result or current in ("", None) or current == {}:
                result[key] = value
        if not has_summary_value(result.get("snapshot_kind")):
            result["snapshot_kind"] = "self_iterate_execute"
        if not has_summary_value(result.get("plan_path")):
            plan_path = first_nonempty_text(self_iterate_execute_decision_contract.get("source_cursor"))
            if plan_path and "/" in plan_path:
                result["plan_path"] = plan_path
        if not has_summary_value(result.get("execute_path")):
            execute_path = first_nonempty_text(self_iterate_execute_decision_contract.get("handled_cursor"))
            if execute_path and "/" in execute_path:
                result["execute_path"] = execute_path
    if self_iterate_report_decision_contract:
        result["self_iterate_report_decision_contract"] = dict(self_iterate_report_decision_contract)
        for key, value in self_iterate_report_decision_contract.items():
            if key in {"decision_basis", "wake_contract"}:
                continue
            current = result.get(key)
            if key not in result or current in ("", None) or current == {}:
                result[key] = value
    cancel_receipt = normalize_cancel_receipt(
        extra_meta.get("cancel_receipt") if isinstance(extra_meta.get("cancel_receipt"), dict) else None,
        extra_meta,
    )
    if cancel_receipt:
        result["cancel_receipt"] = dict(cancel_receipt)
        for key, value in cancel_receipt.items():
            current = result.get(key)
            if isinstance(value, dict):
                if (key not in result or current in ("", None, [], {})) and value:
                    result[key] = dict(value)
                continue
            if isinstance(value, list):
                if (key not in result or current in ("", None, [], {})) and value:
                    result[key] = list(value)
                continue
            if (key not in result or current in ("", None, [], {})) and has_summary_value(value):
                result[key] = value
        if not has_summary_value(result.get("snapshot_kind")):
            result["snapshot_kind"] = "cancel_receipt"
        if not has_summary_value(result.get("coverage_key")):
            result["coverage_key"] = str(cancel_receipt.get("coverage_key", "")).strip()
        if not has_summary_value(result.get("template_id")):
            result["template_id"] = str(cancel_receipt.get("template_id", "")).strip()
        if not isinstance(result.get("coverage_families"), list) or not result.get("coverage_families"):
            result["coverage_families"] = list(cancel_receipt.get("coverage_families", []))
        if not isinstance(result.get("template_families"), list) or not result.get("template_families"):
            result["template_families"] = list(cancel_receipt.get("template_families", []))
    reprove_structured_poc_handoff = normalize_reprove_structured_poc_handoff(
        extra_meta.get("reprove_structured_poc_handoff")
        if isinstance(extra_meta.get("reprove_structured_poc_handoff"), dict)
        else None,
        extra_meta,
    )
    if reprove_structured_poc_handoff:
        result["reprove_structured_poc_handoff"] = dict(reprove_structured_poc_handoff)
        for key, value in reprove_structured_poc_handoff.items():
            current = result.get(key)
            if isinstance(value, dict):
                if (key not in result or current in ("", None, [], {})) and value:
                    result[key] = dict(value)
                continue
            if isinstance(value, list):
                if (key not in result or current in ("", None, [], {})) and value:
                    result[key] = list(value)
                continue
            if (key not in result or current in ("", None, [], {})) and has_summary_value(value):
                result[key] = value
    shared_verdict_receipt = normalize_shared_verdict_receipt(
        extra_meta.get("shared_verdict_receipt") if isinstance(extra_meta.get("shared_verdict_receipt"), dict) else None,
        extra_meta,
    )
    if shared_verdict_receipt:
        result["shared_verdict_receipt"] = dict(shared_verdict_receipt)
        if isinstance(shared_verdict_receipt.get("shared_observation_envelope"), dict) and shared_verdict_receipt.get(
            "shared_observation_envelope"
        ):
            result["shared_observation_envelope"] = dict(shared_verdict_receipt.get("shared_observation_envelope") or {})
        for key in (
            "canonical_coverage_key",
            "canonical_template_id",
            "window_started_at",
            "window_ended_at",
            "final_url",
            "redirect_chain",
        "status_family",
        "observed_state",
            "verdict",
            "conflict_reason",
            "failure_origin",
            "blocking",
            "confidence_weight",
            "shared_verdict_receipt_path",
            "shared_observation_envelope_path",
            "source_path",
            "source_kind",
            "fallback_origin",
            "observation_count",
            "observation_sources",
            "observation_producers",
            "observation_envelope_kind",
            "observation_window",
        "observation_summary",
        "focus_observation",
        "next_stage",
        "stage_transition_target",
        "stage_transition_ready",
        "upstream_evidence",
        "local_verdict",
        ):
            value = shared_verdict_receipt.get(key)
            if value in ("", None, [], {}):
                continue
            current = result.get(key)
            if key not in result or current in ("", None, [], {}):
                result[key] = value
        if not has_summary_value(result.get("snapshot_kind")):
            result["snapshot_kind"] = "shared_verdict_receipt"
        if not has_summary_value(result.get("coverage_key")):
            result["coverage_key"] = str(shared_verdict_receipt.get("coverage_key", "")).strip()
        if not has_summary_value(result.get("template_id")):
            result["template_id"] = str(shared_verdict_receipt.get("template_id", "")).strip()
        if not isinstance(result.get("coverage_families"), list) or not result.get("coverage_families"):
            result["coverage_families"] = list(shared_verdict_receipt.get("coverage_families", []))
        if not isinstance(result.get("template_families"), list) or not result.get("template_families"):
            result["template_families"] = list(shared_verdict_receipt.get("template_families", []))
    stage_receipt = normalize_stage_receipt(
        extra_meta.get("stage_receipt") if isinstance(extra_meta.get("stage_receipt"), dict) else None,
        extra_meta,
    )
    if stage_receipt:
        result["stage_receipt"] = dict(stage_receipt)
        for key, value in stage_receipt.items():
            current = result.get(key)
            if isinstance(value, dict):
                if (key not in result or current in ("", None, [], {})) and value:
                    result[key] = dict(value)
                continue
            if isinstance(value, list):
                if (key not in result or current in ("", None, [], {})) and value:
                    result[key] = list(value)
                continue
            if (key not in result or current in ("", None, [], {})) and has_summary_value(value):
                result[key] = value
        if not has_summary_value(result.get("snapshot_kind")):
            result["snapshot_kind"] = "stage_receipt"
        if not has_summary_value(result.get("coverage_key")):
            result["coverage_key"] = str(stage_receipt.get("coverage_key", "")).strip()
        if not has_summary_value(result.get("template_id")):
            result["template_id"] = str(stage_receipt.get("template_id", "")).strip()
        if not isinstance(result.get("coverage_families"), list) or not result.get("coverage_families"):
            result["coverage_families"] = list(stage_receipt.get("coverage_families", []))
        if not isinstance(result.get("template_families"), list) or not result.get("template_families"):
            result["template_families"] = list(stage_receipt.get("template_families", []))
    failure_receipt = normalize_failure_receipt(
        extra_meta.get("failure_receipt") if isinstance(extra_meta.get("failure_receipt"), dict) else None,
        extra_meta,
    )
    if failure_receipt:
        result["failure_receipt"] = dict(failure_receipt)
        for key, value in failure_receipt.items():
            current = result.get(key)
            if isinstance(value, dict):
                if (key not in result or current in ("", None, [], {})) and value:
                    result[key] = dict(value)
                continue
            if isinstance(value, list):
                if (key not in result or current in ("", None, [], {})) and value:
                    result[key] = list(value)
                continue
            if (key not in result or current in ("", None, [], {})) and has_summary_value(value):
                result[key] = value
        if not has_summary_value(result.get("snapshot_kind")):
            result["snapshot_kind"] = "failure_receipt"
        if not has_summary_value(result.get("coverage_key")):
            result["coverage_key"] = str(failure_receipt.get("coverage_key", "")).strip()
        if not has_summary_value(result.get("template_id")):
            result["template_id"] = str(failure_receipt.get("template_id", "")).strip()
        if not isinstance(result.get("coverage_families"), list) or not result.get("coverage_families"):
            result["coverage_families"] = list(failure_receipt.get("coverage_families", []))
        if not isinstance(result.get("template_families"), list) or not result.get("template_families"):
            result["template_families"] = list(failure_receipt.get("template_families", []))
    contract_evidence_seed: Any = extra_meta.get("contract_evidence")
    if not contract_evidence_seed and failure_receipt:
        contract_evidence_seed = [failure_receipt]
    if not contract_evidence_seed and cancel_receipt:
        contract_evidence_seed = [cancel_receipt]
    if not contract_evidence_seed and shared_verdict_receipt:
        contract_evidence_seed = [shared_verdict_receipt]
    if not contract_evidence_seed and stage_receipt:
        contract_evidence_seed = [stage_receipt]
    contract_evidence = normalize_contract_evidence_list(contract_evidence_seed, extra_meta)
    if contract_evidence:
        result["contract_evidence"] = contract_evidence
    representative_runs = extract_finish_idle_sample_list(extra_meta, "representative_runs")
    if representative_runs or "representative_runs" in extra_meta:
        result["representative_runs"] = representative_runs
    blocking_samples = extract_finish_idle_sample_list(extra_meta, "blocking_samples")
    if blocking_samples or "blocking_samples" in extra_meta:
        result["blocking_samples"] = blocking_samples
    decision_basis = normalize_finish_decision_basis(extra_meta)
    if decision_basis:
        for key in ("decision", "outcome", "reason_code", "decision_reason", "noop_reason_code"):
            value = decision_basis.get(key)
            if value in ("", None):
                continue
            result[key] = value
        result["decision_basis"] = decision_basis
    unselected_reason_summaries = extra_meta.get("unselected_reason_summaries")
    if isinstance(unselected_reason_summaries, list) and unselected_reason_summaries:
        result["unselected_reason_summaries"] = [
            dict(item) if isinstance(item, dict) else item for item in unselected_reason_summaries
        ]
    wake_contract = extra_meta.get("wake_contract")
    if (not isinstance(wake_contract, dict) or not wake_contract) and isinstance(
        self_iterate_report_decision_contract.get("wake_contract"), dict
    ):
        wake_contract = self_iterate_report_decision_contract.get("wake_contract")
    if isinstance(wake_contract, dict) and wake_contract:
        result["wake_contract"] = dict(wake_contract)
    comparison_context = extra_meta.get("comparison_context")
    if isinstance(comparison_context, dict) and comparison_context:
        result["comparison_context"] = dict(comparison_context)
        for key in comparison_keys:
            if key in result:
                continue
            if key in comparison_context:
                result[key] = comparison_context.get(key)
    self_iterate_start_contract = normalize_self_iterate_start_contract(
        extra_meta.get("self_iterate_start_contract")
        if isinstance(extra_meta.get("self_iterate_start_contract"), dict)
        else extra_meta
    )
    if self_iterate_start_contract:
        result["self_iterate_start_contract"] = dict(self_iterate_start_contract)
        for key, value in self_iterate_start_contract.items():
            current = result.get(key)
            if key not in result or current in ("", None) or current == {}:
                result[key] = value
    self_iterate_start_lineage_bridge = normalize_self_iterate_start_lineage_bridge(
        extra_meta.get("self_iterate_start_lineage_bridge")
        if isinstance(extra_meta.get("self_iterate_start_lineage_bridge"), dict)
        else ({**extra_meta, "self_iterate_start_contract": self_iterate_start_contract} if self_iterate_start_contract else {})
    )
    if self_iterate_start_lineage_bridge:
        if isinstance(result.get("self_iterate_start_contract"), dict):
            result["self_iterate_start_contract"] = {
                **result["self_iterate_start_contract"],
                "self_iterate_start_lineage_bridge": dict(self_iterate_start_lineage_bridge),
                "lineage_bridge": dict(self_iterate_start_lineage_bridge),
                "bridge": dict(self_iterate_start_lineage_bridge),
            }
        result["self_iterate_start_lineage_bridge"] = dict(self_iterate_start_lineage_bridge)
        result["lineage_bridge"] = dict(self_iterate_start_lineage_bridge)
        result["bridge"] = dict(self_iterate_start_lineage_bridge)
        bridge_promotions = {
            "lineage_bridge_coverage_key": "coverage_key",
            "lineage_bridge_template_id": "template_id",
            "bridge_kind": "bridge_kind",
            "canonical_coverage_key": "canonical_coverage_key",
            "canonical_template_id": "canonical_template_id",
            "created_run_id": "created_run_id",
            "source_repo": "source_repo",
            "start_stage": "start_stage",
            "source_lineage_bridge_coverage_key": "source_lineage_bridge_coverage_key",
            "source_lineage_bridge_template_id": "source_lineage_bridge_template_id",
            "entrypoint_mode": "entrypoint_mode",
            "trigger_reason": "trigger_reason",
            "expected_next_stage": "expected_next_stage",
            "decision": "decision",
            "reason_code": "reason_code",
            "trigger_source": "trigger_source",
            "handoff_token": "handoff_token",
            "resume_token": "resume_token",
            "compatibility_mode": "compatibility_mode",
            "self_iterate_start_contract_path": "self_iterate_start_contract_path",
            "startup_contract_path": "startup_contract_path",
            "idempotency_key": "idempotency_key",
            "source_cursor": "source_cursor",
            "handled_cursor": "handled_cursor",
            "next_poll_hint": "next_poll_hint",
            "blocking_key": "blocking_key",
            "parent_run_id": "parent_run_id",
            "lineage_parent_run_id": "lineage_parent_run_id",
            "lineage_mode": "lineage_mode",
        }
        for key, source_key in bridge_promotions.items():
            current = result.get(key)
            promoted = self_iterate_start_lineage_bridge.get(source_key)
            if (key not in result or current in ("", None) or current == {}) and has_summary_value(promoted):
                result[key] = promoted
        bridge_list_promotions = {
            "lineage_bridge_coverage_families": "lineage_bridge_coverage_families",
            "lineage_bridge_template_families": "lineage_bridge_template_families",
            "lineage_bridge_resolution_coverage_aliases": "lineage_bridge_resolution_coverage_aliases",
            "lineage_bridge_resolution_template_aliases": "lineage_bridge_resolution_template_aliases",
        }
        for key, source_key in bridge_list_promotions.items():
            current = result.get(key)
            promoted = self_iterate_start_lineage_bridge.get(source_key)
            if (key not in result or not isinstance(current, list) or not current) and isinstance(promoted, list) and promoted:
                result[key] = list(promoted)
        lineage_payload = build_self_iterate_start_lineage_payload(
            {**extra_meta, **result},
            contract=result.get("self_iterate_start_contract"),
            bridge=self_iterate_start_lineage_bridge,
        )
        if lineage_payload:
            result["lineage"] = dict(lineage_payload)
            if isinstance(result.get("self_iterate_start_contract"), dict):
                result["self_iterate_start_contract"] = {
                    **result["self_iterate_start_contract"],
                    "lineage": dict(lineage_payload),
                }
    if self_iterate_start_contract or self_iterate_start_lineage_bridge:
        bridge_coverage_key = str(
            self_iterate_start_lineage_bridge.get("coverage_key")
            or self_iterate_start_lineage_bridge.get("lineage_bridge_coverage_key")
            or ""
        ).strip()
        bridge_template_id = str(
            self_iterate_start_lineage_bridge.get("template_id")
            or self_iterate_start_lineage_bridge.get("lineage_bridge_template_id")
            or ""
        ).strip()
        if not has_summary_value(result.get("coverage_key")):
            result["coverage_key"] = "self_iterate_start_contract"
        if not has_summary_value(result.get("template_id")):
            result["template_id"] = "fallback.self_iterate_start_contract"
        coverage_families = unique_text_list(
            (result.get("coverage_families", []) if isinstance(result.get("coverage_families"), list) else [])
            + (extra_meta.get("coverage_families", []) if isinstance(extra_meta.get("coverage_families"), list) else [])
            + (
                result.get("lineage_bridge_coverage_families", [])
                if isinstance(result.get("lineage_bridge_coverage_families"), list)
                else []
            )
            + (
                extra_meta.get("lineage_bridge_coverage_families", [])
                if isinstance(extra_meta.get("lineage_bridge_coverage_families"), list)
                else []
            )
            + ["self_iterate_start_contract", bridge_coverage_key]
        )
        template_families = unique_text_list(
            (result.get("template_families", []) if isinstance(result.get("template_families"), list) else [])
            + (extra_meta.get("template_families", []) if isinstance(extra_meta.get("template_families"), list) else [])
            + (
                result.get("lineage_bridge_template_families", [])
                if isinstance(result.get("lineage_bridge_template_families"), list)
                else []
            )
            + (
                extra_meta.get("lineage_bridge_template_families", [])
                if isinstance(extra_meta.get("lineage_bridge_template_families"), list)
                else []
            )
            + ["fallback.self_iterate_start_contract", bridge_template_id]
        )
        resolution_coverage_aliases = unique_text_list(
            (
                result.get("resolution_coverage_aliases", [])
                if isinstance(result.get("resolution_coverage_aliases"), list)
                else []
            )
            + (
                extra_meta.get("resolution_coverage_aliases", [])
                if isinstance(extra_meta.get("resolution_coverage_aliases"), list)
                else []
            )
            + (
                result.get("lineage_bridge_resolution_coverage_aliases", [])
                if isinstance(result.get("lineage_bridge_resolution_coverage_aliases"), list)
                else []
            )
            + (
                extra_meta.get("lineage_bridge_resolution_coverage_aliases", [])
                if isinstance(extra_meta.get("lineage_bridge_resolution_coverage_aliases"), list)
                else []
            )
            + ["self_iterate_start_contract", bridge_coverage_key]
        )
        resolution_template_aliases = unique_text_list(
            (
                result.get("resolution_template_aliases", [])
                if isinstance(result.get("resolution_template_aliases"), list)
                else []
            )
            + (
                extra_meta.get("resolution_template_aliases", [])
                if isinstance(extra_meta.get("resolution_template_aliases"), list)
                else []
            )
            + (
                result.get("lineage_bridge_resolution_template_aliases", [])
                if isinstance(result.get("lineage_bridge_resolution_template_aliases"), list)
                else []
            )
            + (
                extra_meta.get("lineage_bridge_resolution_template_aliases", [])
                if isinstance(extra_meta.get("lineage_bridge_resolution_template_aliases"), list)
                else []
            )
            + ["fallback.self_iterate_start_contract", bridge_template_id]
        )
        if coverage_families:
            result["coverage_families"] = coverage_families
        if template_families:
            result["template_families"] = template_families
        if resolution_coverage_aliases:
            result["resolution_coverage_aliases"] = resolution_coverage_aliases
        if resolution_template_aliases:
            result["resolution_template_aliases"] = resolution_template_aliases
    tick_run_advanced_coverage_aliases = unique_text_list(
        (
            result.get("coverage_families", [])
            if isinstance(result.get("coverage_families"), list)
            else []
        )
        + (
            extra_meta.get("coverage_families", [])
            if isinstance(extra_meta.get("coverage_families"), list)
            else []
        )
        + (
            result.get("capability_coverage_aliases", [])
            if isinstance(result.get("capability_coverage_aliases"), list)
            else []
        )
        + (
            extra_meta.get("capability_coverage_aliases", [])
            if isinstance(extra_meta.get("capability_coverage_aliases"), list)
            else []
        )
        + (
            result.get("resolution_coverage_aliases", [])
            if isinstance(result.get("resolution_coverage_aliases"), list)
            else []
        )
        + (
            extra_meta.get("resolution_coverage_aliases", [])
            if isinstance(extra_meta.get("resolution_coverage_aliases"), list)
            else []
        )
        + [first_nonempty_text(result.get("coverage_key"), extra_meta.get("coverage_key"))]
    )
    tick_run_advanced_template_aliases = unique_text_list(
        (
            result.get("template_families", [])
            if isinstance(result.get("template_families"), list)
            else []
        )
        + (
            extra_meta.get("template_families", [])
            if isinstance(extra_meta.get("template_families"), list)
            else []
        )
        + (
            result.get("capability_template_aliases", [])
            if isinstance(result.get("capability_template_aliases"), list)
            else []
        )
        + (
            extra_meta.get("capability_template_aliases", [])
            if isinstance(extra_meta.get("capability_template_aliases"), list)
            else []
        )
        + (
            result.get("resolution_template_aliases", [])
            if isinstance(result.get("resolution_template_aliases"), list)
            else []
        )
        + (
            extra_meta.get("resolution_template_aliases", [])
            if isinstance(extra_meta.get("resolution_template_aliases"), list)
            else []
        )
        + [first_nonempty_text(result.get("template_id"), extra_meta.get("template_id"))]
    )
    tick_run_advanced_signal = bool(
        any(alias in TICK_RUN_ADVANCED_RECEIPT_COVERAGE_FAMILIES for alias in tick_run_advanced_coverage_aliases)
        or any(alias in TICK_RUN_ADVANCED_RECEIPT_TEMPLATE_FAMILIES for alias in tick_run_advanced_template_aliases)
        or (
            str(result.get("reason_code", extra_meta.get("reason_code", ""))).strip() == "run_advanced"
            and all(
                key in result or key in extra_meta
                for key in (
                    "candidate_counts",
                    "selected_run_id",
                    "selected_stage_from",
                    "selected_stage_to",
                    "attempt_id",
                    "lease_id",
                    "progress_seq",
                    "completion_token",
                    "elapsed_ms",
                    "unselected_reason_counts",
                )
            )
        )
    )
    if tick_run_advanced_signal:
        if not has_summary_value(result.get("coverage_key")):
            result["coverage_key"] = TICK_RUN_ADVANCED_RECEIPT_COVERAGE_FAMILIES[0]
        if not has_summary_value(result.get("template_id")):
            result["template_id"] = TICK_RUN_ADVANCED_RECEIPT_TEMPLATE_FAMILIES[0]
        coverage_families = unique_text_list(
            (
                result.get("coverage_families", [])
                if isinstance(result.get("coverage_families"), list)
                else []
            )
            + (
                extra_meta.get("coverage_families", [])
                if isinstance(extra_meta.get("coverage_families"), list)
                else []
            )
            + list(TICK_RUN_ADVANCED_RECEIPT_COVERAGE_FAMILIES)
        )
        template_families = unique_text_list(
            (
                result.get("template_families", [])
                if isinstance(result.get("template_families"), list)
                else []
            )
            + (
                extra_meta.get("template_families", [])
                if isinstance(extra_meta.get("template_families"), list)
                else []
            )
            + list(TICK_RUN_ADVANCED_RECEIPT_TEMPLATE_FAMILIES)
        )
        capability_coverage_aliases = unique_text_list(
            (
                result.get("capability_coverage_aliases", [])
                if isinstance(result.get("capability_coverage_aliases"), list)
                else []
            )
            + (
                extra_meta.get("capability_coverage_aliases", [])
                if isinstance(extra_meta.get("capability_coverage_aliases"), list)
                else []
            )
            + list(TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_ALIASES)
        )
        capability_template_aliases = unique_text_list(
            (
                result.get("capability_template_aliases", [])
                if isinstance(result.get("capability_template_aliases"), list)
                else []
            )
            + (
                extra_meta.get("capability_template_aliases", [])
                if isinstance(extra_meta.get("capability_template_aliases"), list)
                else []
            )
            + list(TICK_RUN_ADVANCED_RECEIPT_CAPABILITY_TEMPLATE_ALIASES)
        )
        resolution_coverage_aliases = unique_text_list(
            (
                result.get("resolution_coverage_aliases", [])
                if isinstance(result.get("resolution_coverage_aliases"), list)
                else []
            )
            + (
                extra_meta.get("resolution_coverage_aliases", [])
                if isinstance(extra_meta.get("resolution_coverage_aliases"), list)
                else []
            )
            + list(TICK_RUN_ADVANCED_RECEIPT_RESOLUTION_COVERAGE_ALIASES)
        )
        resolution_template_aliases = unique_text_list(
            (
                result.get("resolution_template_aliases", [])
                if isinstance(result.get("resolution_template_aliases"), list)
                else []
            )
            + (
                extra_meta.get("resolution_template_aliases", [])
                if isinstance(extra_meta.get("resolution_template_aliases"), list)
                else []
            )
            + list(TICK_RUN_ADVANCED_RECEIPT_RESOLUTION_TEMPLATE_ALIASES)
        )
        if coverage_families:
            result["coverage_families"] = coverage_families
        if template_families:
            result["template_families"] = template_families
        if capability_coverage_aliases:
            result["capability_coverage_aliases"] = capability_coverage_aliases
        if capability_template_aliases:
            result["capability_template_aliases"] = capability_template_aliases
        if resolution_coverage_aliases:
            result["resolution_coverage_aliases"] = resolution_coverage_aliases
        if resolution_template_aliases:
            result["resolution_template_aliases"] = resolution_template_aliases
    next_eligible_contract = normalize_finish_next_eligible_contract(extra_meta)
    if next_eligible_contract:
        result["next_eligible_contract"] = dict(next_eligible_contract)
        for key in ("next_eligible_at", "scan_cost_ms", "candidate_run_count", "runnable_count", "blocked_reason_counts"):
            current = result.get(key)
            if key not in result or current in ("", None) or current == {}:
                result[key] = next_eligible_contract.get(key)
    stage_runtime_contract = normalize_finish_stage_runtime_contract(extra_meta)
    if stage_runtime_contract:
        result["stage_runtime_contract"] = dict(stage_runtime_contract)
        for key in STAGE_RUNTIME_FINISH_DIAGNOSTIC_KEYS:
            if key not in result or not has_summary_value(result.get(key)):
                result[key] = stage_runtime_contract.get(key)
    collect_summary = normalize_finish_collect_summary(extra_meta)
    if collect_summary:
        result["collect_summary"] = collect_summary
        for key in (
            "summary_kind",
            "summary_version",
            "generated_at",
            "board_path",
            "payload_path",
            "board_generated_at",
            "board_snapshot_source",
            "watermark_source",
            "board_watermark",
            "input_watermark",
            "previous_generated_at",
            "previous_board_generated_at",
            "previous_payload_path",
            "previous_board_watermark",
            "previous_board_path",
            "previous_input_watermark",
            "review_input_source",
            "board_stats",
            "counts",
            "input_baseline",
            "group_count",
            "covered_group_count",
            "open_group_count",
            "actionable_group_count",
            "low_signal_group_count",
            "previous_summary",
            "previous_collect_summary",
        ):
            if key not in result or not has_summary_value(result.get(key)):
                result[key] = collect_summary.get(key)
        if not has_summary_value(result.get("input_watermark")):
            if has_summary_value(collect_summary.get("input_watermark")):
                result["input_watermark"] = collect_summary.get("input_watermark")
            elif has_summary_value(collect_summary.get("board_watermark")):
                result["input_watermark"] = collect_summary.get("board_watermark")
    return result


def normalize_finish_nonnegative_int(value: Any) -> int:
    try:
        return max(int(value or 0), 0)
    except (TypeError, ValueError):
        return 0


def normalize_finish_counter_map(value: Any, *, keep_zero: bool = False) -> Dict[str, int]:
    if not isinstance(value, dict):
        return {}
    normalized: Dict[str, int] = {}
    for key, raw in value.items():
        name = str(key or "").strip()
        if not name:
            continue
        count = normalize_finish_nonnegative_int(raw)
        if count > 0 or keep_zero:
            normalized[name] = count
    return normalized


def build_collect_summary_count_aliases(
    *,
    group_count: Any = 0,
    covered_group_count: Any = 0,
    open_group_count: Any = 0,
    actionable_group_count: Any = 0,
    low_signal_group_count: Any = 0,
) -> Dict[str, int]:
    return {
        "total": normalize_finish_nonnegative_int(group_count),
        "covered": normalize_finish_nonnegative_int(covered_group_count),
        "open": normalize_finish_nonnegative_int(open_group_count),
        "actionable": normalize_finish_nonnegative_int(actionable_group_count),
        "low_signal": normalize_finish_nonnegative_int(low_signal_group_count),
    }


COLLECT_SUMMARY_PREVIOUS_ALIAS_KEYS = (
    "previous_collect_summary",
    "previous_summary",
)


def normalize_finish_collect_summary(extra_meta: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(extra_meta, dict) or not extra_meta:
        return {}
    summary = dict(extra_meta.get("collect_summary") or {}) if isinstance(extra_meta.get("collect_summary"), dict) else {}
    summary_counts = summary.get("counts") if isinstance(summary.get("counts"), dict) else {}
    summary_board_stats = summary.get("board_stats") if isinstance(summary.get("board_stats"), dict) else {}
    extra_counts = extra_meta.get("counts") if isinstance(extra_meta.get("counts"), dict) else {}
    board_stats = extra_meta.get("board_stats") if isinstance(extra_meta.get("board_stats"), dict) else {}
    previous_summary: Dict[str, Any] = {}
    for container in (extra_meta, summary):
        if not isinstance(container, dict):
            continue
        for key in COLLECT_SUMMARY_PREVIOUS_ALIAS_KEYS:
            candidate = container.get(key)
            if not isinstance(candidate, dict):
                continue
            previous_summary = normalize_finish_collect_summary({"collect_summary": candidate})
            if previous_summary:
                break
        if previous_summary:
            break
    summary_kind = str(
        extra_meta.get("summary_kind")
        or summary.get("summary_kind")
        or SELF_ITERATE_COLLECT_SUMMARY_KIND
        or ""
    ).strip()
    summary_version = normalize_finish_nonnegative_int(
        extra_meta.get("summary_version")
        if extra_meta.get("summary_version") not in ("", None)
        else summary.get("summary_version", SELF_ITERATE_COLLECT_SUMMARY_VERSION)
    )
    if summary_version <= 0:
        summary_version = SELF_ITERATE_COLLECT_SUMMARY_VERSION
    generated_at = str(
        extra_meta.get("board_generated_at")
        or extra_meta.get("generated_at")
        or extra_meta.get("snapshot_generated_at")
        or summary.get("board_generated_at")
        or summary.get("generated_at")
        or summary.get("snapshot_generated_at")
        or ""
    ).strip()
    generated_at_watermark = str(
        extra_meta.get("board_watermark")
        or summary.get("board_watermark")
        or extra_meta.get("input_watermark")
        or summary.get("input_watermark")
        or ""
    ).strip()
    generated_at_watermark_source = str(
        extra_meta.get("watermark_source")
        or summary.get("watermark_source")
        or ""
    ).strip()
    if (
        not generated_at
        and generated_at_watermark
        and (
            generated_at_watermark_source == "board_generated_at"
            or parse_event_ts(generated_at_watermark) is not None
        )
    ):
        generated_at = generated_at_watermark
    generated_at = resolve_collect_summary_generated_at(
        generated_at,
        board_path=extra_meta.get("board_path") or summary.get("board_path") or "",
        board_watermark=extra_meta.get("board_watermark") or summary.get("board_watermark") or "",
        input_watermark=extra_meta.get("input_watermark") or summary.get("input_watermark") or "",
    )
    defaults = {
        "generated_at": str(
            extra_meta.get("generated_at")
            or summary.get("generated_at")
            or generated_at
            or ""
        ).strip(),
        "board_path": str(extra_meta.get("board_path") or summary.get("board_path") or "").strip(),
        "payload_path": str(extra_meta.get("payload_path") or summary.get("payload_path") or "").strip(),
        "board_generated_at": generated_at,
        "board_snapshot_source": str(
            extra_meta.get("board_snapshot_source")
            or extra_meta.get("snapshot_source")
            or summary.get("board_snapshot_source")
            or summary.get("snapshot_source")
            or ""
        ).strip(),
        "review_input_source": str(
            extra_meta.get("review_input_source")
            or extra_meta.get("input_source")
            or summary.get("review_input_source")
            or summary.get("input_source")
            or "self_iterate_collect"
        ).strip(),
        "watermark_source": str(
            extra_meta.get("watermark_source")
            or summary.get("watermark_source")
            or ""
        ).strip(),
        "input_watermark": str(
            extra_meta.get("input_watermark")
            or extra_meta.get("board_watermark")
            or summary.get("input_watermark")
            or summary.get("board_watermark")
            or generated_at
            or ""
        ).strip(),
        "board_watermark": str(
            extra_meta.get("board_watermark")
            or extra_meta.get("input_watermark")
            or summary.get("board_watermark")
            or summary.get("input_watermark")
            or generated_at
            or ""
        ).strip(),
        "previous_generated_at": str(
            extra_meta.get("previous_generated_at")
            or summary.get("previous_generated_at")
            or previous_summary.get("generated_at")
            or previous_summary.get("board_generated_at")
            or previous_summary.get("input_watermark")
            or previous_summary.get("previous_input_watermark")
            or previous_summary.get("board_watermark")
            or previous_summary.get("previous_board_watermark")
            or ""
        ).strip(),
        "previous_board_generated_at": str(
            extra_meta.get("previous_board_generated_at")
            or summary.get("previous_board_generated_at")
            or extra_meta.get("previous_generated_at")
            or summary.get("previous_generated_at")
            or previous_summary.get("board_generated_at")
            or previous_summary.get("generated_at")
            or previous_summary.get("input_watermark")
            or previous_summary.get("previous_input_watermark")
            or previous_summary.get("board_watermark")
            or previous_summary.get("previous_board_watermark")
            or ""
        ).strip(),
        "previous_payload_path": str(
            extra_meta.get("previous_payload_path")
            or summary.get("previous_payload_path")
            or previous_summary.get("payload_path")
            or previous_summary.get("previous_payload_path")
            or ""
        ).strip(),
        "previous_input_watermark": str(
            extra_meta.get("previous_generated_at")
            or extra_meta.get("previous_board_generated_at")
            or summary.get("previous_generated_at")
            or summary.get("previous_board_generated_at")
            or extra_meta.get("previous_input_watermark")
            or summary.get("previous_input_watermark")
            or previous_summary.get("generated_at")
            or previous_summary.get("board_generated_at")
            or previous_summary.get("input_watermark")
            or previous_summary.get("previous_input_watermark")
            or previous_summary.get("board_watermark")
            or previous_summary.get("previous_board_watermark")
            or ""
        ).strip(),
        "previous_board_watermark": str(
            extra_meta.get("previous_board_watermark")
            or extra_meta.get("previous_board_generated_at")
            or extra_meta.get("previous_generated_at")
            or extra_meta.get("previous_input_watermark")
            or summary.get("previous_board_watermark")
            or summary.get("previous_board_generated_at")
            or summary.get("previous_generated_at")
            or summary.get("previous_input_watermark")
            or previous_summary.get("board_generated_at")
            or previous_summary.get("generated_at")
            or previous_summary.get("input_watermark")
            or previous_summary.get("previous_input_watermark")
            or previous_summary.get("board_watermark")
            or previous_summary.get("previous_board_watermark")
            or ""
        ).strip(),
        "previous_board_path": str(
            extra_meta.get("previous_board_path")
            or summary.get("previous_board_path")
            or previous_summary.get("board_path")
            or previous_summary.get("previous_board_path")
            or ""
        ).strip(),
    }
    if summary_kind and not str(summary.get("summary_kind", "")).strip():
        summary["summary_kind"] = summary_kind
    if "summary_version" not in summary or normalize_finish_nonnegative_int(summary.get("summary_version")) <= 0:
        summary["summary_version"] = summary_version
    for key, value in defaults.items():
        if value and not str(summary.get(key, "")).strip():
            summary[key] = value
    if not summary.get("generated_at"):
        board_generated_at = str(summary.get("board_generated_at", "")).strip()
        if board_generated_at:
            summary["generated_at"] = board_generated_at
    if not summary.get("board_generated_at"):
        generated_at_alias = str(summary.get("generated_at", "")).strip()
        if generated_at_alias:
            summary["board_generated_at"] = generated_at_alias
    for key in (
        "group_count",
        "covered_group_count",
        "open_group_count",
        "actionable_group_count",
        "low_signal_group_count",
    ):
        if key in summary:
            summary[key] = normalize_finish_nonnegative_int(summary.get(key))
        elif key in extra_meta:
            summary[key] = normalize_finish_nonnegative_int(extra_meta.get(key))
        elif key == "group_count":
            summary[key] = normalize_finish_nonnegative_int(
                summary_counts.get(
                    "total",
                    extra_counts.get("total", board_stats.get("group_count", summary_board_stats.get("group_count", 0))),
                )
            )
        elif key == "covered_group_count":
            summary[key] = normalize_finish_nonnegative_int(
                summary_counts.get(
                    "covered",
                    extra_counts.get(
                        "covered",
                        board_stats.get("covered_group_count", summary_board_stats.get("covered_group_count", 0)),
                    ),
                )
            )
        elif key == "open_group_count":
            summary[key] = normalize_finish_nonnegative_int(
                summary_counts.get(
                    "open",
                    extra_counts.get(
                        "open",
                        board_stats.get("open_group_count", summary_board_stats.get("open_group_count", 0)),
                    ),
                )
            )
        elif key == "actionable_group_count":
            summary[key] = normalize_finish_nonnegative_int(
                summary_counts.get(
                    "actionable",
                    extra_counts.get(
                        "actionable",
                        board_stats.get("actionable_group_count", summary_board_stats.get("actionable_group_count", 0)),
                    ),
                )
            )
        elif key == "low_signal_group_count":
            summary[key] = normalize_finish_nonnegative_int(
                summary_counts.get(
                    "low_signal",
                    extra_counts.get(
                        "low_signal",
                        board_stats.get("low_signal_group_count", summary_board_stats.get("low_signal_group_count", 0)),
                    ),
                )
            )
    summary["counts"] = build_collect_summary_count_aliases(
        group_count=summary.get("group_count", 0),
        covered_group_count=summary.get("covered_group_count", 0),
        open_group_count=summary.get("open_group_count", 0),
        actionable_group_count=summary.get("actionable_group_count", 0),
        low_signal_group_count=summary.get("low_signal_group_count", 0),
    )
    summary["board_stats"] = {
        "group_count": normalize_finish_nonnegative_int(
            summary.get("group_count", summary_board_stats.get("group_count", board_stats.get("group_count", 0)))
        ),
        "covered_group_count": normalize_finish_nonnegative_int(
            summary.get(
                "covered_group_count",
                summary_board_stats.get("covered_group_count", board_stats.get("covered_group_count", 0)),
            )
        ),
        "open_group_count": normalize_finish_nonnegative_int(
            summary.get("open_group_count", summary_board_stats.get("open_group_count", board_stats.get("open_group_count", 0)))
        ),
        "actionable_group_count": normalize_finish_nonnegative_int(
            summary.get(
                "actionable_group_count",
                summary_board_stats.get("actionable_group_count", board_stats.get("actionable_group_count", 0)),
            )
        ),
        "low_signal_group_count": normalize_finish_nonnegative_int(
            summary.get(
                "low_signal_group_count",
                summary_board_stats.get("low_signal_group_count", board_stats.get("low_signal_group_count", 0)),
            )
        ),
    }
    if not summary.get("board_watermark"):
        board_generated_at = str(summary.get("board_generated_at", "")).strip()
        if board_generated_at:
            summary["board_watermark"] = board_generated_at
    if not summary.get("input_watermark"):
        board_watermark = str(summary.get("board_watermark", "")).strip()
        if board_watermark:
            summary["input_watermark"] = board_watermark
    if not summary.get("board_watermark"):
        input_watermark = str(summary.get("input_watermark", "")).strip()
        if input_watermark:
            summary["board_watermark"] = input_watermark
    if not summary.get("previous_input_watermark"):
        previous_board_watermark = str(summary.get("previous_board_watermark", "")).strip()
        if previous_board_watermark:
            summary["previous_input_watermark"] = previous_board_watermark
    if not summary.get("previous_board_watermark"):
        previous_input_watermark = str(summary.get("previous_input_watermark", "")).strip()
        if previous_input_watermark:
            summary["previous_board_watermark"] = previous_input_watermark
    if not summary.get("previous_generated_at"):
        previous_board_generated_at = str(summary.get("previous_board_generated_at", "")).strip()
        if previous_board_generated_at:
            summary["previous_generated_at"] = previous_board_generated_at
    if not summary.get("previous_board_generated_at"):
        previous_generated_at = str(summary.get("previous_generated_at", "")).strip()
        if previous_generated_at:
            summary["previous_board_generated_at"] = previous_generated_at
    canonical_previous_summary = dict(previous_summary) if previous_summary else {}
    previous_summary_rehydrate_source = canonical_previous_summary if canonical_previous_summary else summary
    if (
        not any(
            has_summary_value(canonical_previous_summary.get(key))
            for key in ("board_path", "payload_path")
        )
        and any(
            has_summary_value(previous_summary_rehydrate_source.get(key))
            for key in (
                "previous_board_path",
                "previous_payload_path",
                "previous_input_watermark",
                "previous_board_watermark",
            )
        )
    ):
        canonical_previous_summary = normalize_finish_collect_summary(
            {
                "collect_summary": {
                    "board_path": str(previous_summary_rehydrate_source.get("previous_board_path", "") or "").strip(),
                    "payload_path": str(previous_summary_rehydrate_source.get("previous_payload_path", "") or "").strip(),
                    "board_generated_at": str(
                        previous_summary_rehydrate_source.get("previous_board_watermark", "")
                        or previous_summary_rehydrate_source.get("previous_input_watermark", "")
                        or ""
                    ).strip(),
                    "review_input_source": str(
                        previous_summary_rehydrate_source.get("review_input_source", "") or ""
                    ).strip(),
                    "board_watermark": str(
                        previous_summary_rehydrate_source.get("previous_board_watermark", "")
                        or previous_summary_rehydrate_source.get("previous_input_watermark", "")
                        or ""
                    ).strip(),
                    "input_watermark": str(
                        previous_summary_rehydrate_source.get("previous_input_watermark", "")
                        or previous_summary_rehydrate_source.get("previous_board_watermark", "")
                        or ""
                    ).strip(),
                }
            }
        )
    if not canonical_previous_summary and any(
        has_summary_value(summary.get(key))
        for key in (
            "previous_board_path",
            "previous_payload_path",
            "previous_input_watermark",
            "previous_board_watermark",
        )
    ):
        canonical_previous_summary = normalize_finish_collect_summary(
            {
                "collect_summary": {
                    "board_path": str(summary.get("previous_board_path", "") or "").strip(),
                    "payload_path": str(summary.get("previous_payload_path", "") or "").strip(),
                    "board_generated_at": str(
                        summary.get("previous_board_watermark", "")
                        or summary.get("previous_input_watermark", "")
                        or ""
                    ).strip(),
                    "review_input_source": str(summary.get("review_input_source", "") or "").strip(),
                    "board_watermark": str(
                        summary.get("previous_board_watermark", "")
                        or summary.get("previous_input_watermark", "")
                        or ""
                    ).strip(),
                    "input_watermark": str(
                        summary.get("previous_input_watermark", "")
                        or summary.get("previous_board_watermark", "")
                        or ""
                    ).strip(),
                }
            }
        )
    if canonical_previous_summary:
        for key in COLLECT_SUMMARY_PREVIOUS_ALIAS_KEYS:
            canonical_previous_summary.pop(key, None)
        summary["previous_summary"] = dict(canonical_previous_summary)
        summary["previous_collect_summary"] = dict(canonical_previous_summary)
    input_baseline = build_collect_summary_input_baseline(summary)
    if input_baseline:
        summary["input_baseline"] = input_baseline
    if not summary.get("watermark_source"):
        board_path_text = str(summary.get("board_path", "")).strip()
        board_generated_at = str(summary.get("board_generated_at", "")).strip()
        board_watermark = str(summary.get("board_watermark", "")).strip()
        input_watermark = str(summary.get("input_watermark", "")).strip()
        if board_generated_at and (board_watermark == board_generated_at or input_watermark == board_generated_at):
            summary["watermark_source"] = "board_generated_at"
        elif board_path_text and board_watermark == Path(board_path_text).name:
            summary["watermark_source"] = "board_path_basename"
        elif input_watermark:
            summary["watermark_source"] = "input_watermark"
        elif board_watermark:
            summary["watermark_source"] = "board_watermark"
    meaningful = any(
        has_summary_value(summary.get(key))
        for key in (
            "generated_at",
            "board_path",
            "payload_path",
            "board_generated_at",
            "watermark_source",
            "board_watermark",
            "input_watermark",
            "previous_generated_at",
            "previous_board_generated_at",
            "previous_payload_path",
            "previous_board_watermark",
            "previous_board_path",
            "previous_input_watermark",
            "review_input_source",
            "board_stats",
            "counts",
            "input_baseline",
            "group_count",
            "covered_group_count",
            "open_group_count",
            "actionable_group_count",
            "low_signal_group_count",
        )
    )
    return summary if meaningful else {}


def normalize_finish_next_eligible_contract(extra_meta: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(extra_meta, dict) or not extra_meta:
        return {}
    contract = (
        dict(extra_meta.get("next_eligible_contract") or {})
        if isinstance(extra_meta.get("next_eligible_contract"), dict)
        else {}
    )
    if not contract and not any(
        key in extra_meta
        for key in (
            "next_eligible_at",
            "scan_cost_ms",
            "candidate_run_count",
            "runnable_count",
            "blocked_reason_counts",
            "candidate_counts",
            "next_check_hint",
            "reason_code",
            "wake_contract",
        )
    ):
        return {}

    candidate_counts = normalize_finish_counter_map(
        contract.get("candidate_counts")
        if isinstance(contract.get("candidate_counts"), dict)
        else extra_meta.get("candidate_counts"),
        keep_zero=True,
    )

    candidate_run_count = contract.get("candidate_run_count")
    if candidate_run_count is None and "candidate_run_count" in extra_meta:
        candidate_run_count = extra_meta.get("candidate_run_count")
    if candidate_run_count is None and candidate_counts:
        candidate_run_count = sum(candidate_counts.values())
    candidate_run_count = normalize_finish_nonnegative_int(candidate_run_count)

    runnable_count = contract.get("runnable_count")
    if runnable_count is None and "runnable_count" in extra_meta:
        runnable_count = extra_meta.get("runnable_count")
    if runnable_count is None:
        runnable_count = candidate_counts.get("runnable", 0)
    runnable_count = normalize_finish_nonnegative_int(runnable_count)

    blocked_reason_counts = normalize_finish_counter_map(
        contract.get("blocked_reason_counts")
        if isinstance(contract.get("blocked_reason_counts"), dict)
        else extra_meta.get("blocked_reason_counts")
    )
    if not blocked_reason_counts and candidate_counts:
        blocked_reason_counts = {
            key: value for key, value in candidate_counts.items() if key != "runnable" and value > 0
        }

    scan_cost_ms = contract.get("scan_cost_ms")
    if scan_cost_ms is None and "scan_cost_ms" in extra_meta:
        scan_cost_ms = extra_meta.get("scan_cost_ms")
    scan_cost_ms = normalize_finish_nonnegative_int(scan_cost_ms)

    next_check_hint = str(contract.get("next_check_hint") or extra_meta.get("next_check_hint") or "").strip()
    observed_at = str(
        contract.get("observed_at")
        or extra_meta.get("observed_at")
        or extra_meta.get("checked_at")
        or extra_meta.get("state_updated_at")
        or ""
    ).strip()
    next_eligible_at = str(contract.get("next_eligible_at") or extra_meta.get("next_eligible_at") or "").strip()
    if not next_eligible_at:
        if runnable_count > 0 and observed_at:
            next_eligible_at = observed_at
        elif parse_event_ts(next_check_hint) is not None:
            next_eligible_at = next_check_hint

    normalized = dict(contract)
    normalized.update(
        {
            "next_eligible_at": next_eligible_at,
            "scan_cost_ms": scan_cost_ms,
            "candidate_run_count": candidate_run_count,
            "runnable_count": runnable_count,
            "blocked_reason_counts": blocked_reason_counts,
        }
    )
    if candidate_counts:
        normalized["candidate_counts"] = candidate_counts
    if observed_at and "observed_at" not in normalized:
        normalized["observed_at"] = observed_at
    reason_code = str(contract.get("reason_code") or extra_meta.get("reason_code") or "").strip()
    if reason_code and "reason_code" not in normalized:
        normalized["reason_code"] = reason_code
    wake_contract = contract.get("wake_contract") if isinstance(contract.get("wake_contract"), dict) else {}
    if not wake_contract and isinstance(extra_meta.get("wake_contract"), dict):
        wake_contract = dict(extra_meta.get("wake_contract") or {})
    if wake_contract:
        normalized["wake_contract"] = dict(wake_contract)
    for optional_key in (
        "artifact_key",
        "restart_stage",
        "blocking_key",
        "dependency_name",
        "retry_after_seconds",
        "wake_source",
        "watchdog_repair_policy",
        "top_blocker",
        "next_check_hint",
        "next_retry_run_id",
        "state_updated_at",
    ):
        if optional_key in extra_meta and optional_key not in normalized:
            normalized[optional_key] = extra_meta.get(optional_key)
    return normalized


def normalize_finish_stage_runtime_contract(extra_meta: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(extra_meta, dict) or not extra_meta:
        return {}
    contract = (
        dict(extra_meta.get("stage_runtime_contract") or {})
        if isinstance(extra_meta.get("stage_runtime_contract"), dict)
        else {}
    )
    if not contract:
        contract = {
            key: extra_meta.get(key)
            for key in (*STAGE_RUNTIME_FINISH_OPTIONAL_KEYS, *STAGE_RUNTIME_FINISH_DIAGNOSTIC_KEYS)
            if key in extra_meta
        }
    else:
        for key in (*STAGE_RUNTIME_FINISH_OPTIONAL_KEYS, *STAGE_RUNTIME_FINISH_DIAGNOSTIC_KEYS):
            if key in contract and has_summary_value(contract.get(key)):
                continue
            if key in extra_meta and has_summary_value(extra_meta.get(key)):
                contract[key] = extra_meta.get(key)
    normalized: Dict[str, Any] = {}
    for key in (*STAGE_RUNTIME_FINISH_OPTIONAL_KEYS, *STAGE_RUNTIME_FINISH_DIAGNOSTIC_KEYS):
        if key not in contract:
            continue
        raw = contract.get(key)
        if key in {"attempt_number", "progress_seq"}:
            try:
                normalized[key] = int(raw or 0)
            except (TypeError, ValueError):
                normalized[key] = 0
            continue
        if raw is None:
            normalized[key] = ""
        elif isinstance(raw, str):
            normalized[key] = raw.strip()
        else:
            normalized[key] = raw
    if not any(key in normalized for key in STAGE_RUNTIME_FINISH_DIAGNOSTIC_KEYS):
        return {}
    return normalized


def resolve_codex_failure_signal(meta: Optional[Dict[str, Any]], events: List[Dict[str, Any]]) -> Dict[str, Any]:
    signal: Dict[str, Any] = {}
    sources: List[Dict[str, Any]] = []
    if isinstance(meta, dict) and meta:
        sources.append(meta)
    for item in reversed(events[-20:]):
        context = item.get("context")
        if isinstance(context, dict) and context:
            sources.append(context)
    for source in sources:
        base = source.get("codex_failure_envelope") if isinstance(source.get("codex_failure_envelope"), dict) else {}
        merged = dict(base)
        merged.update(source)
        for key in (
            "reason_code",
            "failure_class",
            "failure_family",
            "dependency_name",
            "http_status",
            "retry_after_seconds",
            "retry_after_raw",
            "backoff_seconds",
            "watchdog_repair_policy",
            "timeout_seconds",
            "exit_code",
            "last_message_present",
            "json_valid",
            "codex_model",
            "stdout_tail",
            "stderr_tail",
        ):
            value = merged.get(key)
            if isinstance(value, str):
                value = value.strip()
            if value in ("", None):
                continue
            if key in {"last_message_present", "json_valid"}:
                signal[key] = bool(value)
            elif key in {"timeout_seconds", "exit_code"}:
                signal[key] = value
            else:
                signal[key] = squish_text(value, 280)
    return signal


def augment_events_with_finish_context(events: List[Dict[str, Any]], extra_meta: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    synthetic_context = {}
    synthetic_context.update(codex_failure_meta(extra_meta))
    synthetic_context.update(finish_event_meta(extra_meta))
    if not synthetic_context:
        return list(events)
    synthetic_event = {
        "ts": now_iso(),
        "level": "info",
        "message": "session finished",
        "context": synthetic_context,
    }
    return [*events, synthetic_event]


def load_suggestion_resolutions() -> Dict[str, Dict[str, Any]]:
    path = suggestion_resolution_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    result: Dict[str, Dict[str, Any]] = {}
    for fingerprint, payload in data.items():
        if not isinstance(payload, dict):
            continue
        key = str(fingerprint or "").strip()
        if not key:
            continue
        result[key] = payload
    return result


def save_suggestion_resolutions(resolutions: Dict[str, Dict[str, Any]]) -> Path:
    path = suggestion_resolution_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(resolutions, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def build_resolution_update(
    fingerprint: str = "",
    *,
    resolution_status: str,
    covered_by: str = "",
    notes: str = "",
    actor: str = "system",
    implemented_features: Optional[List[str]] = None,
    compatibility_notes: str = "",
    coverage_key: str = "",
    template_id: str = "",
    related_fingerprints: Optional[List[str]] = None,
    resolution_coverage_aliases: Optional[List[str]] = None,
    resolution_template_aliases: Optional[List[str]] = None,
) -> Dict[str, Any]:
    normalized_fingerprint = str(fingerprint or "").strip()
    normalized_coverage_key, normalized_template_id = normalize_template_keys(
        coverage_key,
        template_id,
        mirror=False,
    )
    if not normalized_fingerprint and not normalized_coverage_key and not normalized_template_id:
        raise ValueError("fingerprint, coverage_key, or template_id is required")
    allowed = {"open", "covered", "expired", "rejected"}
    normalized_status = str(resolution_status or "").strip().lower()
    if normalized_status not in allowed:
        raise ValueError(f"unsupported resolution_status: {resolution_status}")
    normalized_features = normalize_fingerprint_list(implemented_features or [])
    normalized_related_fingerprints = normalize_fingerprint_list(related_fingerprints or [])
    normalized_resolution_coverage_aliases = normalize_resolution_alias_list(
        resolution_coverage_aliases or [],
        kind="coverage_key",
    )
    normalized_resolution_template_aliases = normalize_resolution_alias_list(
        resolution_template_aliases or [],
        kind="template_id",
    )
    return {
        "fingerprint": normalized_fingerprint,
        "coverage_key": normalized_coverage_key,
        "template_id": normalized_template_id,
        "related_fingerprints": normalized_related_fingerprints,
        "resolution_coverage_aliases": normalized_resolution_coverage_aliases,
        "resolution_template_aliases": normalized_resolution_template_aliases,
        "resolution_status": normalized_status,
        "covered_by": squish_text(covered_by, 200),
        "notes": squish_text(notes, 280),
        "actor": squish_text(actor, 80),
        "implemented_features": normalized_features,
        "compatibility_notes": squish_text(compatibility_notes, 280),
    }


def build_suggestion_template_indexes(entries: List[Dict[str, Any]]) -> tuple[Dict[str, set[str]], Dict[str, set[str]]]:
    coverage_index: Dict[str, set[str]] = {}
    template_index: Dict[str, set[str]] = {}
    for entry in entries:
        record = entry.get("record")
        if not isinstance(record, dict):
            continue
        fingerprint = str(record.get("fingerprint", "")).strip()
        if not fingerprint:
            continue
        normalized_coverage = normalize_suggestion_record_coverage(record)
        for coverage_key in normalized_coverage.get("resolution_coverage_keys", []):
            coverage_index.setdefault(coverage_key, set()).add(fingerprint)
        for template_id in normalized_coverage.get("resolution_template_ids", []):
            template_index.setdefault(template_id, set()).add(fingerprint)
    return coverage_index, template_index


def upsert_resolution_record(
    resolutions: Dict[str, Dict[str, Any]],
    storage_key: str,
    *,
    update: Dict[str, Any],
    fingerprint: str,
    coverage_key: str,
    template_id: str,
    moment: dt.datetime,
) -> Optional[Dict[str, Any]]:
    normalized_storage_key = str(storage_key or "").strip()
    if not normalized_storage_key:
        return None
    current = resolutions.get(normalized_storage_key, {})
    new_record = {
        "fingerprint": fingerprint,
        "coverage_key": coverage_key,
        "template_id": template_id,
        "resolution_coverage_aliases": normalize_resolution_alias_list(
            update.get("resolution_coverage_aliases", []),
            kind="coverage_key",
        ),
        "resolution_template_aliases": normalize_resolution_alias_list(
            update.get("resolution_template_aliases", []),
            kind="template_id",
        ),
        "resolution_status": str(update.get("resolution_status", "")).strip(),
        "covered_by": squish_text(update.get("covered_by", ""), 200),
        "notes": squish_text(update.get("notes", ""), 280),
        "actor": squish_text(update.get("actor", ""), 80),
        "implemented_features": normalize_fingerprint_list(update.get("implemented_features", [])),
        "compatibility_notes": squish_text(update.get("compatibility_notes", ""), 280),
        "resolution_key": normalized_storage_key,
        "updated_at": moment.isoformat(),
        "created_at": str(current.get("created_at", "")).strip() or moment.isoformat(),
    }
    comparable_current = dict(current) if isinstance(current, dict) else {}
    comparable_current.pop("updated_at", None)
    comparable_new = dict(new_record)
    comparable_new.pop("updated_at", None)
    if comparable_current != comparable_new:
        resolutions[normalized_storage_key] = new_record
        return new_record
    return None


def resolve_record_resolution(record: Dict[str, Any], resolutions: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    fingerprint = str(record.get("fingerprint", "")).strip()
    normalized_coverage = normalize_suggestion_record_coverage(record)
    coverage_key = str(normalized_coverage.get("coverage_key", "")).strip()
    template_id = str(normalized_coverage.get("template_id", "")).strip()
    legacy_coverage_key, legacy_template_id = legacy_resolution_aliases_for_fingerprint(fingerprint)
    merged: Dict[str, Any] = {}
    lookup_keys: List[str] = []
    coverage_aliases = unique_text_list(
        list(normalized_coverage.get("resolution_coverage_keys", [])) + [legacy_coverage_key]
    )
    template_aliases = unique_text_list(
        list(normalized_coverage.get("resolution_template_ids", [])) + [legacy_template_id]
    )
    for lookup_key in (
        [resolution_alias_key("template_id", value) for value in template_aliases]
        + [resolution_alias_key("coverage_key", value) for value in coverage_aliases]
        + [fingerprint]
    ):
        if lookup_key and lookup_key not in lookup_keys:
            lookup_keys.append(lookup_key)
    for lookup_key in lookup_keys:
        payload = resolutions.get(lookup_key, {})
        if isinstance(payload, dict):
            merged.update(payload)
    if merged:
        if "resolution_coverage_aliases" not in merged and coverage_aliases:
            merged["resolution_coverage_aliases"] = coverage_aliases
        if "resolution_template_aliases" not in merged and template_aliases:
            merged["resolution_template_aliases"] = template_aliases
    return merged


def write_suggestion_brief(changed: List[Dict[str, Any]], board: Dict[str, Any], *, active_time: Optional[dt.datetime] = None) -> Path:
    moment = active_time or now_utc()
    directory = suggestion_brief_dir(moment)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"suggestion-brief-{moment.strftime('%Y%m%d-%H%M%S')}.md"
    changed_rows = []
    changed_fingerprints = {str(item.get("fingerprint", "")).strip() for item in changed}
    groups = board.get("groups", []) if isinstance(board.get("groups"), list) else []
    group_map = {
        str(item.get("fingerprint", "")).strip(): item
        for item in groups
        if isinstance(item, dict) and str(item.get("fingerprint", "")).strip()
    }
    for item in changed:
        fingerprint = str(item.get("fingerprint", "")).strip()
        group = group_map.get(fingerprint, {})
        changed_rows.append(
            {
                "fingerprint": fingerprint,
                "headline": str(group.get("headline", "")).strip(),
                "covered_by": str(item.get("covered_by", "")).strip(),
                "implemented_features": item.get("implemented_features", []),
                "compatibility_notes": str(item.get("compatibility_notes", "")).strip(),
                "notes": str(item.get("notes", "")).strip(),
            }
        )
    open_actionable = [
        item
        for item in groups
        if isinstance(item, dict) and item.get("actionable") and str(item.get("resolution_status", "")).strip() != "covered"
    ]
    lines = [
        f"generated_at: {moment.isoformat()}",
        f"covered_now: {len(changed_rows)}",
        f"remaining_actionable_open: {len(open_actionable)}",
        "",
        "Updated",
    ]
    if changed_rows:
        for row in changed_rows:
            lines.append(f"- {row['fingerprint']} | {row['headline']} | {row['covered_by']}")
            if row["implemented_features"]:
                lines.append(f"  implemented: {', '.join(row['implemented_features'])}")
            if row["compatibility_notes"]:
                lines.append(f"  compatibility: {row['compatibility_notes']}")
            if row["notes"]:
                lines.append(f"  notes: {row['notes']}")
    else:
        lines.append("- none")
    lines.extend(["", "Still Open"])
    if open_actionable:
        for item in open_actionable:
            lines.append(
                f"- {item.get('fingerprint')} | {item.get('headline')} | category={item.get('category')} | occurrences={item.get('occurrences')}"
            )
    else:
        lines.append("- none")
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return path


def apply_suggestion_resolution_updates(updates: List[Dict[str, Any]], *, active_time: Optional[dt.datetime] = None) -> Path:
    moment = active_time or now_utc()
    resolutions = load_suggestion_resolutions()
    entries = load_suggestion_feed(window_days=3650, active_time=moment)
    coverage_index, template_index = build_suggestion_template_indexes(entries)
    changed: List[Dict[str, Any]] = []
    for update in updates:
        fingerprint = str(update.get("fingerprint", "")).strip()
        coverage_key, template_id = normalize_template_keys(
            update.get("coverage_key"),
            update.get("template_id"),
            mirror=False,
        )
        related_fingerprints = normalize_fingerprint_list(update.get("related_fingerprints"))
        coverage_aliases = unique_text_list(
            ([coverage_key] if coverage_key else [])
            + normalize_resolution_alias_list(update.get("resolution_coverage_aliases", []), kind="coverage_key")
        )
        template_aliases = unique_text_list(
            ([template_id] if template_id else [])
            + normalize_resolution_alias_list(update.get("resolution_template_aliases", []), kind="template_id")
        )
        if not fingerprint and not coverage_key and not template_id:
            continue
        matched_fingerprints: set[str] = set()
        if fingerprint:
            matched_fingerprints.add(fingerprint)
        matched_fingerprints.update(related_fingerprints)
        for coverage_alias in coverage_aliases:
            matched_fingerprints.update(coverage_index.get(coverage_alias, set()))
            alias_changed = upsert_resolution_record(
                resolutions,
                resolution_alias_key("coverage_key", coverage_alias),
                update=update,
                fingerprint="",
                coverage_key=coverage_key,
                template_id=template_id,
                moment=moment,
            )
            if alias_changed:
                changed.append(alias_changed)
            matched_fingerprints.update(legacy_resolution_fingerprints_for_alias(coverage_alias, ""))
        for template_alias in template_aliases:
            matched_fingerprints.update(template_index.get(template_alias, set()))
            alias_changed = upsert_resolution_record(
                resolutions,
                resolution_alias_key("template_id", template_alias),
                update=update,
                fingerprint="",
                coverage_key=coverage_key,
                template_id=template_id,
                moment=moment,
            )
            if alias_changed:
                changed.append(alias_changed)
            matched_fingerprints.update(legacy_resolution_fingerprints_for_alias("", template_alias))
        matched_fingerprints.update(legacy_resolution_fingerprints_for_alias(coverage_key, template_id))
        for matched_fingerprint in sorted(item for item in matched_fingerprints if item):
            direct_changed = upsert_resolution_record(
                resolutions,
                matched_fingerprint,
                update=update,
                fingerprint=matched_fingerprint,
                coverage_key=coverage_key,
                template_id=template_id,
                moment=moment,
            )
            if direct_changed:
                changed.append(direct_changed)
    path = save_suggestion_resolutions(resolutions)
    board = build_suggestion_board(active_time=moment)
    board_dir = suggestion_board_dir(moment)
    board_dir.mkdir(parents=True, exist_ok=True)
    board_path = board_dir / f"suggestion-board-{moment.strftime('%Y%m%d-%H%M%S')}.json"
    board_path.write_text(json.dumps(board, ensure_ascii=False, indent=2), encoding="utf-8")
    fingerprint_changes = [item for item in changed if str(item.get("fingerprint", "")).strip()]
    if fingerprint_changes:
        write_suggestion_brief(fingerprint_changes, board, active_time=moment)
    return path


def mark_suggestion_resolution(
    fingerprint: str,
    *,
    resolution_status: str,
    covered_by: str = "",
    notes: str = "",
    actor: str = "system",
    implemented_features: Optional[List[str]] = None,
    compatibility_notes: str = "",
    active_time: Optional[dt.datetime] = None,
) -> Path:
    update = build_resolution_update(
        fingerprint,
        resolution_status=resolution_status,
        covered_by=covered_by,
        notes=notes,
        actor=actor,
        implemented_features=implemented_features,
        compatibility_notes=compatibility_notes,
    )
    return apply_suggestion_resolution_updates([update], active_time=active_time)


def normalize_fingerprint_list(value: Any) -> List[str]:
    if isinstance(value, list):
        raw_items = value
    elif isinstance(value, str):
        raw_items = [part.strip() for part in value.split(",")]
    else:
        return []
    seen = set()
    normalized: List[str] = []
    for item in raw_items:
        text = str(item or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        normalized.append(text)
    return normalized


def apply_resolution_updates_from_meta(extra_meta: Optional[Dict[str, Any]], *, active_time: Optional[dt.datetime] = None) -> List[str]:
    if not isinstance(extra_meta, dict) or not extra_meta:
        return []
    fingerprints = normalize_fingerprint_list(extra_meta.get("covered_suggestion_fingerprints"))
    coverage_keys = normalize_fingerprint_list(
        extra_meta.get("covered_suggestion_coverage_keys") or extra_meta.get("covered_coverage_keys")
    )
    template_ids = normalize_fingerprint_list(
        extra_meta.get("covered_suggestion_template_ids") or extra_meta.get("covered_template_ids")
    )
    if not fingerprints and not coverage_keys and not template_ids:
        return []
    covered_by = str(extra_meta.get("covered_by", "")).strip()
    notes = str(extra_meta.get("covered_notes", "")).strip() or str(extra_meta.get("resolution_notes", "")).strip()
    actor = str(extra_meta.get("covered_actor", "")).strip() or "session_finalize"
    implemented_features = normalize_fingerprint_list(extra_meta.get("implemented_features"))
    compatibility_notes = str(extra_meta.get("compatibility_notes", "")).strip()
    updates = []
    for fingerprint in fingerprints:
        updates.append(
            build_resolution_update(
                fingerprint,
                resolution_status="covered",
                covered_by=covered_by,
                notes=notes,
                actor=actor,
                implemented_features=implemented_features,
                compatibility_notes=compatibility_notes,
            )
        )
    for coverage_key in coverage_keys:
        updates.append(
            build_resolution_update(
                resolution_status="covered",
                covered_by=covered_by,
                notes=notes,
                actor=actor,
                implemented_features=implemented_features,
                compatibility_notes=compatibility_notes,
                coverage_key=coverage_key,
            )
        )
    for template_id in template_ids:
        updates.append(
            build_resolution_update(
                resolution_status="covered",
                covered_by=covered_by,
                notes=notes,
                actor=actor,
                implemented_features=implemented_features,
                compatibility_notes=compatibility_notes,
                template_id=template_id,
            )
        )
    apply_suggestion_resolution_updates(updates, active_time=active_time)
    return [str(item.get("fingerprint", "")).strip() for item in updates if str(item.get("fingerprint", "")).strip()]


def build_suggestion_board(window_days: int = 30, active_time: Optional[dt.datetime] = None) -> Dict[str, Any]:
    now = active_time or now_utc()
    entries = load_suggestion_feed(window_days=window_days, active_time=now)
    resolutions = load_suggestion_resolutions()
    groups: Dict[str, Dict[str, Any]] = {}
    actionable_group_count = 0
    low_signal_group_count = 0
    open_group_count = 0
    covered_group_count = 0
    for entry in entries:
        record = entry.get("record")
        if not isinstance(record, dict):
            continue
        fingerprint = str(record.get("fingerprint", "")).strip()
        if not fingerprint:
            continue
        bucket = groups.setdefault(
            fingerprint,
            {
                "fingerprint": fingerprint,
                "headline": record.get("headline", ""),
                "suggestion": record.get("suggestion", ""),
                "category": record.get("category", ""),
                "scope": record.get("scope", ""),
                "not_applicable_when": record.get("not_applicable_when", ""),
                "expected_gain": record.get("expected_gain", ""),
                "occurrences": 0,
                "_tasks": set(),
                "_stages": set(),
                "_statuses": set(),
                "_sources": set(),
                "_aggressiveness": set(),
                "_confidence": set(),
                "_repos": set(),
                "_last_seen_at": "",
                "_latest_record": {},
                "_actionable": is_actionable_suggestion(record),
                "_resolution": resolutions.get(fingerprint, {}),
            },
        )
        bucket["occurrences"] += 1
        bucket["_tasks"].add(str(record.get("source_task", "")).strip())
        bucket["_stages"].add(str(record.get("source_stage", "")).strip())
        bucket["_statuses"].add(str(record.get("source_status", "")).strip())
        bucket["_sources"].add(str(record.get("source", "")).strip())
        bucket["_aggressiveness"].add(str(record.get("aggressiveness", "")).strip())
        bucket["_confidence"].add(str(record.get("confidence", "")).strip())
        bucket["_repos"].add(str(record.get("source_repo", "")).strip())
        ts = str(entry.get("ts", "")).strip()
        if ts and ts > bucket["_last_seen_at"]:
            bucket["_last_seen_at"] = ts
            bucket["_latest_record"] = record
        elif not bucket["_latest_record"]:
            bucket["_latest_record"] = record

    grouped: List[Dict[str, Any]] = []
    for bucket in groups.values():
        actionable = bool(bucket["_actionable"])
        resolution = resolve_record_resolution(bucket["_latest_record"], resolutions)
        resolution_status = str(resolution.get("resolution_status", "")).strip() or "open"
        latest_record = bucket["_latest_record"] if isinstance(bucket["_latest_record"], dict) else {}
        normalized_coverage = normalize_suggestion_record_coverage(latest_record)
        coverage_key = str(normalized_coverage.get("coverage_key", "")).strip()
        template_id = str(normalized_coverage.get("template_id", "")).strip()
        legacy_coverage_key, legacy_template_id = legacy_resolution_aliases_for_fingerprint(bucket["fingerprint"])
        if not coverage_key and legacy_coverage_key:
            coverage_key = legacy_coverage_key
        if not template_id and legacy_template_id:
            template_id = legacy_template_id
        coverage_families = unique_text_list(
            list(normalized_coverage.get("coverage_families", [])) + [coverage_key, legacy_coverage_key]
        )
        template_families = unique_text_list(
            list(normalized_coverage.get("template_families", [])) + [template_id, legacy_template_id]
        )
        if resolution_status == "covered":
            covered_group_count += 1
        else:
            open_group_count += 1
        if actionable:
            actionable_group_count += 1
        else:
            low_signal_group_count += 1
        grouped.append(
            {
                "fingerprint": bucket["fingerprint"],
                "headline": bucket["headline"],
                "suggestion": bucket["suggestion"],
                "category": bucket["category"],
                "coverage_key": coverage_key,
                "template_id": template_id,
                "coverage_families": coverage_families,
                "template_families": template_families,
                "scope": bucket["scope"],
                "not_applicable_when": bucket["not_applicable_when"],
                "expected_gain": bucket["expected_gain"],
                "occurrences": bucket["occurrences"],
                "last_seen_at": bucket["_last_seen_at"],
                "tasks": sorted(item for item in bucket["_tasks"] if item),
                "stages": sorted(item for item in bucket["_stages"] if item),
                "statuses": sorted(item for item in bucket["_statuses"] if item),
                "sources": sorted(item for item in bucket["_sources"] if item),
                "aggressiveness": sorted(item for item in bucket["_aggressiveness"] if item),
                "confidence": sorted(item for item in bucket["_confidence"] if item),
                "repos": sorted(item for item in bucket["_repos"] if item),
                "source_task": str(latest_record.get("source_task", "")).strip(),
                "session_path": str(latest_record.get("session_path", "")).strip(),
                "evidence": [
                    dict(item) if isinstance(item, dict) else item
                    for item in list(latest_record.get("evidence", []))[:6]
                ]
                if isinstance(latest_record.get("evidence"), list)
                else [],
                "snapshot_kind": str(latest_record.get("source_snapshot_kind", "")).strip(),
                "decision": str(latest_record.get("source_decision", "")).strip(),
                "reason_code": str(latest_record.get("source_reason_code", "")).strip(),
                "compare_key": str(latest_record.get("source_compare_key", "")).strip(),
                "compared_values": dict(latest_record.get("source_compared_values", {}))
                if isinstance(latest_record.get("source_compared_values"), dict)
                else {},
                "input_watermark": squish_text(latest_record.get("source_input_watermark", ""), 120),
                "handled_watermark": squish_text(latest_record.get("source_handled_watermark", ""), 120),
                "next_expected_trigger": squish_text(latest_record.get("source_next_expected_trigger", ""), 120),
                "wake_source": str(latest_record.get("source_wake_source", "")).strip(),
                "recommended_sleep_ms": latest_record.get("source_recommended_sleep_ms"),
                "resume_token": str(latest_record.get("source_resume_token", "")).strip(),
                "next_expected_event_ts": str(latest_record.get("source_next_expected_event_ts", "")).strip(),
                "skip_reason_family": str(latest_record.get("source_skip_reason_family", "")).strip(),
                "lock_state": str(latest_record.get("source_lock_state", "")).strip(),
                "lock_owner_task": str(latest_record.get("source_lock_owner_task", "")).strip(),
                "lock_owner_pid": latest_record.get("source_lock_owner_pid"),
                "lock_owner_run_id": str(latest_record.get("source_lock_owner_run_id", "")).strip(),
                "lock_stage": str(latest_record.get("source_lock_stage", "")).strip(),
                "lock_file_path": str(latest_record.get("source_lock_file_path", "")).strip(),
                "lock_file_mtime": str(latest_record.get("source_lock_file_mtime", "")).strip(),
                "representative_runs": [
                    dict(item) if isinstance(item, dict) else item
                    for item in list(latest_record.get("source_representative_runs", []))[:3]
                ]
                if isinstance(latest_record.get("source_representative_runs"), list)
                else [],
                "blocking_samples": [
                    dict(item) if isinstance(item, dict) else item
                    for item in list(latest_record.get("source_blocking_samples", []))[:3]
                ]
                if isinstance(latest_record.get("source_blocking_samples"), list)
                else [],
                "decision_basis": dict(latest_record.get("source_decision_basis", {}))
                if isinstance(latest_record.get("source_decision_basis"), dict)
                else {},
                "failure_class": str(latest_record.get("source_failure_class", "")).strip(),
                "failure_family": str(latest_record.get("source_failure_family", "")).strip(),
                "dependency_name": str(latest_record.get("source_dependency_name", "")).strip(),
                "http_status": str(latest_record.get("source_http_status", "")).strip(),
                "retry_after_seconds": latest_record.get("source_retry_after_seconds"),
                "retry_after_raw": str(latest_record.get("source_retry_after_raw", "")).strip(),
                "backoff_seconds": latest_record.get("source_backoff_seconds"),
                "watchdog_repair_policy": str(latest_record.get("source_watchdog_repair_policy", "")).strip(),
                "timeout_seconds": latest_record.get("source_timeout_seconds"),
                "exit_code": latest_record.get("source_exit_code"),
                "last_message_present": bool(latest_record.get("source_last_message_present", False)),
                "json_valid": bool(latest_record.get("source_json_valid", False)),
                "codex_model": str(latest_record.get("source_codex_model", "")).strip(),
                "stdout_tail": squish_text(latest_record.get("source_stdout_tail", ""), 280),
                "stderr_tail": squish_text(latest_record.get("source_stderr_tail", ""), 280),
                "actionable": actionable,
                "resolution_status": resolution_status,
                "covered_by": str(resolution.get("covered_by", "")).strip(),
                "resolution_notes": str(resolution.get("notes", "")).strip(),
                "resolution_updated_at": str(resolution.get("updated_at", "")).strip(),
                "implemented_features": resolution.get("implemented_features", []),
                "compatibility_notes": str(resolution.get("compatibility_notes", "")).strip(),
            }
        )
    grouped.sort(key=lambda item: (-int(item.get("occurrences", 0)), str(item.get("last_seen_at", ""))), reverse=False)
    return {
        "generated_at": now.isoformat(),
        "window_days": window_days,
        "suggestion_count": len(entries),
        "group_count": len(grouped),
        "actionable_group_count": actionable_group_count,
        "low_signal_group_count": low_signal_group_count,
        "open_group_count": open_group_count,
        "covered_group_count": covered_group_count,
        "groups": grouped,
    }


def load_suggestion_board_snapshot(path: Path) -> Dict[str, Any]:
    board_path = Path(path).expanduser()
    if not board_path.exists():
        raise FileNotFoundError(f"suggestion board does not exist: {board_path}")
    data = parse_json_text(board_path.read_text(encoding="utf-8", errors="ignore"), {})
    if not isinstance(data, dict):
        raise ValueError(f"suggestion board is not a JSON object: {board_path}")
    groups = data.get("groups", [])
    if groups is None:
        data["groups"] = []
    elif not isinstance(groups, list):
        raise ValueError(f"suggestion board groups must be a list: {board_path}")
    return data


def summarize_suggestion_board(board: Dict[str, Any], *, top_n: int = 8) -> Dict[str, Any]:
    groups = board.get("groups", []) if isinstance(board.get("groups"), list) else []
    normalized_groups = [item for item in groups if isinstance(item, dict)]
    open_groups = [item for item in normalized_groups if str(item.get("resolution_status", "")).strip() != "covered"]
    covered_groups = [item for item in normalized_groups if str(item.get("resolution_status", "")).strip() == "covered"]
    open_actionable = [item for item in open_groups if item.get("actionable")]

    def _row(item: Dict[str, Any], *, covered: bool) -> Dict[str, Any]:
        row = {
            "fingerprint": str(item.get("fingerprint", "")).strip(),
            "headline": str(item.get("headline", "")).strip(),
            "category": str(item.get("category", "")).strip(),
            "coverage_key": str(item.get("coverage_key", "")).strip(),
            "template_id": str(item.get("template_id", "")).strip(),
            "coverage_families": unique_text_list(list(item.get("coverage_families", [])))
            if isinstance(item.get("coverage_families"), list)
            else [],
            "template_families": unique_text_list(list(item.get("template_families", [])))
            if isinstance(item.get("template_families"), list)
            else [],
            "occurrences": int(item.get("occurrences", 0) or 0),
            "last_seen_at": str(item.get("last_seen_at", "")).strip(),
            "resolution_status": str(item.get("resolution_status", "")).strip() or "open",
            "source_task": str(item.get("source_task", "")).strip(),
            "session_path": str(item.get("session_path", "")).strip(),
            "snapshot_kind": str(item.get("snapshot_kind", "")).strip(),
            "decision": str(item.get("decision", "")).strip(),
            "reason_code": str(item.get("reason_code", "")).strip(),
            "compare_key": str(item.get("compare_key", "")).strip(),
            "compared_values": dict(item.get("compared_values", {}))
            if isinstance(item.get("compared_values"), dict)
            else {},
            "input_watermark": squish_text(item.get("input_watermark", ""), 120),
            "handled_watermark": squish_text(item.get("handled_watermark", ""), 120),
            "next_expected_trigger": squish_text(item.get("next_expected_trigger", ""), 120),
            "wake_source": str(item.get("wake_source", "")).strip(),
            "recommended_sleep_ms": item.get("recommended_sleep_ms"),
            "resume_token": str(item.get("resume_token", "")).strip(),
            "next_expected_event_ts": str(item.get("next_expected_event_ts", "")).strip(),
            "skip_reason_family": str(item.get("skip_reason_family", "")).strip(),
            "lock_state": str(item.get("lock_state", "")).strip(),
            "lock_owner_task": str(item.get("lock_owner_task", "")).strip(),
            "lock_owner_pid": item.get("lock_owner_pid"),
            "lock_owner_run_id": str(item.get("lock_owner_run_id", "")).strip(),
            "lock_stage": str(item.get("lock_stage", "")).strip(),
            "lock_file_path": str(item.get("lock_file_path", "")).strip(),
            "lock_file_mtime": str(item.get("lock_file_mtime", "")).strip(),
            "representative_runs": [
                dict(entry) if isinstance(entry, dict) else entry
                for entry in list(item.get("representative_runs", []))[:3]
            ]
            if isinstance(item.get("representative_runs"), list)
            else [],
            "evidence": [
                dict(entry) if isinstance(entry, dict) else entry
                for entry in list(item.get("evidence", []))[:6]
            ]
            if isinstance(item.get("evidence"), list)
            else [],
            "blocking_samples": [
                dict(entry) if isinstance(entry, dict) else entry
                for entry in list(item.get("blocking_samples", []))[:3]
            ]
            if isinstance(item.get("blocking_samples"), list)
            else [],
            "decision_basis": dict(item.get("decision_basis", {}))
            if isinstance(item.get("decision_basis"), dict)
            else {},
            "failure_class": str(item.get("failure_class", "")).strip(),
            "failure_family": str(item.get("failure_family", "")).strip(),
            "dependency_name": str(item.get("dependency_name", "")).strip(),
            "http_status": str(item.get("http_status", "")).strip(),
            "retry_after_seconds": item.get("retry_after_seconds"),
            "retry_after_raw": str(item.get("retry_after_raw", "")).strip(),
            "backoff_seconds": item.get("backoff_seconds"),
            "watchdog_repair_policy": str(item.get("watchdog_repair_policy", "")).strip(),
            "timeout_seconds": item.get("timeout_seconds"),
            "exit_code": item.get("exit_code"),
            "last_message_present": bool(item.get("last_message_present", False)),
            "json_valid": bool(item.get("json_valid", False)),
            "codex_model": str(item.get("codex_model", "")).strip(),
            "stdout_tail": squish_text(item.get("stdout_tail", ""), 280),
            "stderr_tail": squish_text(item.get("stderr_tail", ""), 280),
        }
        if covered:
            row["covered_by"] = str(item.get("covered_by", "")).strip()
            row["resolution_updated_at"] = str(item.get("resolution_updated_at", "")).strip()
        else:
            row["actionable"] = bool(item.get("actionable"))
        return row

    return {
        "generated_at": str(board.get("generated_at", "")).strip(),
        "group_count": int(board.get("group_count", len(normalized_groups)) or 0),
        "open_group_count": int(board.get("open_group_count", len(open_groups)) or 0),
        "covered_group_count": int(board.get("covered_group_count", len(covered_groups)) or 0),
        "actionable_group_count": int(board.get("actionable_group_count", len(open_actionable)) or 0),
        "low_signal_group_count": int(board.get("low_signal_group_count", 0) or 0),
        "top_open": [_row(item, covered=False) for item in open_actionable[:top_n]],
        "top_covered": [_row(item, covered=True) for item in covered_groups[:top_n]],
    }


def write_suggestion_board(window_days: int = 30, active_time: Optional[dt.datetime] = None) -> Path:
    now = active_time or now_utc()
    board = build_suggestion_board(window_days=window_days, active_time=now)
    directory = suggestion_board_dir(now)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"suggestion-board-{now.strftime('%Y%m%d-%H%M%S')}.json"
    path.write_text(json.dumps(board, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def resolve_codex_base_url() -> str:
    env_value = os.environ.get("OPENAI_BASE_URL", "").strip() or os.environ.get("BASE_URL", "").strip()
    if env_value:
        return env_value
    cfg_path = workspace_root() / "state" / "vuln_pipeline" / "config.json"
    if not cfg_path.exists():
        return ""
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        return ""
    return str(cfg.get("codex_base_url", "") or "").strip()


def fallback_suggestion(task: str, status: str, events: List[Dict[str, Any]], meta: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    fragments: List[str] = []
    for item in events[-20:]:
        fragments.append(str(item.get("message", "")))
        context = item.get("context")
        if isinstance(context, dict) and context:
            fragments.append(json.dumps(context, ensure_ascii=False, sort_keys=True))
    joined = "\n".join(fragments)
    lowered = joined.lower()
    codex_signal = resolve_codex_failure_signal(meta, events)
    signal_reason_code = str(codex_signal.get("reason_code", "")).strip().lower()
    signal_failure_class = str(codex_signal.get("failure_class", "")).strip().lower()
    signal_failure_family = str(codex_signal.get("failure_family", "")).strip().lower()
    if (
        signal_reason_code == DEPENDENCY_CAPACITY_REASON_CODE
        or signal_failure_class == DEPENDENCY_CAPACITY_FAILURE_CLASS
        or signal_failure_family == DEPENDENCY_CAPACITY_FAILURE_CLASS
        or "insufficient_quota" in lowered
        or "quota exceeded" in lowered
        or "billing hard limit" in lowered
        or "account limit" in lowered
        or "capacity exhausted" in lowered
    ):
        return build_fallback_template(
            headline="把外部依赖容量失败升级为统一 dependency-capacity 门控",
            suggestion="为 Codex/外部 API 的 403 quota、容量耗尽、账户限额等失败固定输出 dependency_capacity_blocked reason_code、dependency_capacity failure family 和显式 wake contract，让阶段内直接判成 dependency-capacity blocked，而不是普通 stage failure。",
            rationale="这能把外部容量问题和仓库故障、脚本错误、普通执行失败分层，避免污染 watchdog 修复优先级与历史建议。",
            category="accuracy",
            coverage_key=DEPENDENCY_CAPACITY_COVERAGE_KEY,
        )
    if (
        signal_reason_code in {"codex_base_url_missing", "watchdog_repair_codex_base_url_missing"}
        or
        "codex_base_url_missing" in lowered
        or "missing codex_base_url/openai_base_url" in lowered
        or "缺少 codex_base_url" in joined
    ):
        return build_fallback_template(
            headline="为 codex 执行链路固定校验并继承 base_url",
            suggestion="让自我迭代和 watchdog 在调用 codex 前固定校验 codex_base_url/OPENAI_BASE_URL，并把缺失原因结构化写成 reason_code，避免运行时静默回落成普通失败。",
            rationale="这能把配置缺失和代码逻辑失败明确分层，并让 watchdog 在缺少 relay/base_url 时直接进入可修复判因分支。",
            category="handoff_quality",
            coverage_key="codex_base_url_validation",
        )
    if (
        signal_reason_code in {"codex_cli_missing", "watchdog_repair_codex_cli_missing"}
        or
        "codex_cli_missing" in lowered
        or "codex executable not found" in lowered
        or "codex executable not found in path" in lowered
    ):
        return build_fallback_template(
            headline="把 codex 缺失判成独立 reason code 并交给 watchdog",
            suggestion="让自我迭代和 watchdog 在 codex 二进制缺失时输出统一的 codex_cli_missing reason_code，并直接走 graceful degradation 与看门狗修复分支，而不是混进普通 exec failed。",
            rationale="这能避免下次 codex 不在 PATH 时误判成流水线逻辑故障，也让 watchdog 更快选择降级、补环境或延后重试。",
            category="autonomy",
            coverage_key="codex_cli_missing_reason_code",
        )
    if (
        signal_reason_code in {"codex_exec_timeout", "watchdog_repair_codex_exec_timeout"}
        or signal_failure_class == "timeout"
        or
        "codex_exec_timeout" in lowered
        or "repair exec timed out" in lowered
        or "codex exec timed out" in lowered
    ):
        return build_fallback_template(
            headline="把 codex 超时和普通失败分开判因",
            suggestion="让 codex 执行链路固定输出 timeout 类 reason_code、stdout/stderr 尾部和超时秒数，watchdog 遇到这类问题时优先走重试或降载，而不是当成通用逻辑错误。",
            rationale="超时通常是资源、网络或模型端抖动，不该和 JSON 解析失败或代码缺陷混成一类。",
            category="throughput",
            coverage_key="codex_timeout_reason_code",
        )
    if (
        signal_reason_code in {
            "codex_exec_nonzero",
            "codex_exec_oserror",
            "codex_exec_exception",
            "codex_output_empty",
            "codex_output_invalid_json",
            "watchdog_repair_codex_exec_nonzero",
            "watchdog_repair_codex_exec_oserror",
            "watchdog_repair_codex_output_empty",
            "watchdog_repair_codex_output_invalid_json",
        }
        or signal_failure_class in {"unavailable", "invalid_output"}
        or
        "codex_exec_nonzero" in lowered
        or "codex_exec_oserror" in lowered
        or "codex_output_empty" in lowered
        or "codex_output_invalid_json" in lowered
    ):
        return build_fallback_template(
            headline="给 codex 不可用状态补稳定的结构化判因",
            suggestion="把 codex exec nonzero、OS error、空输出、非法 JSON 统一细分成稳定 reason_code，并让 watchdog 和建议系统直接消费这些字段，不再只看一条模糊失败文本。",
            rationale="只有先稳定细分不可用类型，后续自愈和自我迭代才能对症处理，而不是重复生成泛化建议。",
            category="accuracy",
            coverage_key="codex_unavailable_reason_code_envelope",
        )
    if (
        "\"stage\": \"SELF_ITERATE_RECONCILE\"" in joined
        or "SELF_ITERATE_RECONCILE" in joined
        or "self_iterate_reconcile" in lowered
        or "deterministic reconcile" in lowered
        or "确定性覆盖收敛" in joined
    ):
        return build_fallback_template(
            headline="在 REVIEW 后前置确定性覆盖收敛阶段",
            suggestion="在 SELF_ITERATE_REVIEW 之后固定插入 deterministic reconcile 阶段，先依据 capability_flags、script_capability_proof 和 coverage_key 直接应用 mark_covered，再进入 analyze。",
            rationale="这样即使 SELF_ITERATE_ANALYZE 卡住，已实现能力也会先在 review/reconcile 之间完成落账，不再长期停留在 open。",
            category="autonomy",
            coverage_key="self_iterate_deterministic_reconcile_stage",
        )
    if (
        "self_iterate_start_created" in lowered
        or "\"snapshot_kind\": \"self_iterate_start\"" in lowered
        or "\"snapshot_kind\":\"self_iterate_start\"" in lowered
        or "\"trigger_reason\": \"self_iterate_start\"" in lowered
        or "\"trigger_reason\":\"self_iterate_start\"" in lowered
        or "\"trigger_source\": \"self_iterate_start\"" in lowered
        or "\"trigger_source\":\"self_iterate_start\"" in lowered
    ):
        return build_fallback_template(
            headline="固定把自我迭代启动写成结构化 start contract",
            suggestion="让 self_iterate_start 在创建 run 时稳定输出 created_run_id、start_stage、trigger_reason、resume_token 与 lineage bridge，并统一归档为 self_iterate_start_contract。",
            rationale="这样启动阶段不会被泛化成普通 SELF_ITERATE 建议，后续阶段与 watchdog 也能直接复用同一份启动交接对象。",
            category="handoff_quality",
            coverage_key="self_iterate_start_contract",
        )
    if "\"stage\": \"SELF_ITERATE" in joined or "SELF_ITERATE_" in joined or "自我迭代" in joined:
        return build_fallback_template(
            headline="自我迭代阶段固定读取流水线代码与建议账本",
            suggestion="让 SELF_ITERATE 各阶段在整理、分析和计划时固定读取流水线代码、runtime 日志、suggestion board 与 watchdog 聚合账本，避免只基于单次建议文本做局部判断。",
            rationale="这能把自我迭代从读一条建议升级为在 SELF_ITERATE_REVIEW 里落一份 self_iterate_review.json，统一带上 board、ledger、脚本能力证明和输入快照，后续阶段与 fallback 都直接消费同一份证据面。",
            category="autonomy",
            coverage_key="self_iterate_review_evidence_bundle",
        )
    if "reprove" in lowered or "poc" in lowered:
        return build_fallback_template(
            headline="把 PoC 输入与 REPROVE 结果做成结构化交接",
            suggestion="在 REPROVE 阶段固定输出 PoC 脚本路径、执行命令、运行产物和失败判因字段，避免后续把解析遗漏误判成漏洞无效或缺少证据。",
            rationale="这能把漏洞挖掘流水线里的验证失败拆成证据缺失、解析缺失和目标真实失败三类，减少误回退和误放弃。",
            category="accuracy",
            coverage_key="reprove_structured_poc_handoff",
        )
    if (
        "watchdog repair candidate order" in lowered
        or "watchdog deprioritized older failed run" in lowered
        or "最新失败优先" in joined
        or "旧失败降权" in joined
    ):
        return build_fallback_template(
            headline="watchdog 先处理最新失败并下调同 repo 旧失败优先级",
            suggestion="把 watchdog 的 repair 候选排序固定成最新失败优先，并把同 repo 的旧失败 run 显式降权记录下来，避免旧失败抢占新失败的自愈窗口。",
            rationale="这能把跨 run 的调度公平性问题转成稳定可观测的证据，既减少新故障被旧故障挡住，也能让建议系统持续看见这一类问题。",
            category="accuracy",
            coverage_key="watchdog_candidate_priority_policy",
        )
    if (
        "watchdog repair ledger inconsistency detected" in lowered
        or "watchdog aggregate ledger status" in lowered and "ledger_consistent" in lowered
        or "聚合账本" in joined
        or "ledger inconsistency" in lowered
    ):
        return build_fallback_template(
            headline="修复成功后强制刷写 watchdog 聚合账本",
            suggestion="把 repair 成功、pipeline_repairs.json 更新、last_run.json 更新做成同一条可核对的聚合账本事件，若任一账本落后于 repair 结果就立即告警并生成建议。",
            rationale="这能把 side-file 落账缺口暴露为一等观测信号，避免修复已发生但建议系统和后续巡检看不到最终落账状态。",
            category="handoff_quality",
            coverage_key="watchdog_repair_ledger_audit",
        )
    if (
        "protonmail" in lowered
        or "缺少当天成功心跳" in joined
        or "成功心跳不是今天的结果" in joined
        or "com.silas.protonmail.check.daily" in joined
    ):
        return build_fallback_template(
            headline="把邮件检查心跳与 launchctl 失败原因结构化输出",
            suggestion="让邮件检查流水线同时输出当天成功心跳状态、launchctl 最近退出码和 stderr 尾部摘要，避免把调度失败、脚本失败和当天尚未成功混成一类问题。",
            rationale="邮件检查故障往往来自心跳缺失与调度器异常交织，先结构化分层才能让 watchdog 和自我迭代持续给出稳定建议。",
            category="handoff_quality",
            coverage_key="proton_mail_digest_failure_envelope",
        )
    if (
        "tick 成功心跳已过期" in joined
        or "缺少 tick 成功心跳" in joined
        or "com.silas.vuln.pipeline.tick" in joined
        or "tick日志尾部" in joined
    ):
        return build_fallback_template(
            headline="把 tick 心跳过期与真实卡死分开判因",
            suggestion="让 tick 监控固定区分心跳过期、launchctl 调度失败、tick 脚本异常和流水线真实卡死，避免 watchdog 只看到统一的 stale heartbeat 表象。",
            rationale="这能减少对漏洞挖掘流水线的误重启和误修复，同时让建议系统更准确地区分调度层故障与业务层故障。",
            category="throughput",
            coverage_key="tick_heartbeat_failure_envelope",
        )
    if "timeout" in lowered or "超时" in joined:
        return build_fallback_template(
            headline="补更多阶段内进度点",
            suggestion="在长耗时步骤中继续细化里程碑式进度日志，让慢任务和真卡死更早区分，减少无效等待。",
            rationale="这类建议只增加可观测性，不改变阶段边界，对其它阶段也安全。",
            category="throughput",
            coverage_key="long_running_progress_milestones",
            confidence="medium",
        )
    if status.lower() in {"failed", "error"}:
        return build_fallback_template(
            headline="先缩小失败定位面",
            suggestion="优先补能区分输入问题、目标项目问题、流水线逻辑问题的判因日志，再决定是否增加重试或自愈动作。",
            rationale="先把失败分层能提升后续修复准确性，且不会误导其它阶段。",
            category="accuracy",
            coverage_key="failure_cause_classification",
        )
    return build_fallback_template(
        headline="保留当前主流程，继续压缩重复判断",
        suggestion="下一步优先减少重复扫描和重复验证，把关键判断结果结构化复用给后续步骤，提升整体效率与一致性。",
        rationale="这是跨阶段都成立的效率建议，不会破坏现有主逻辑。",
        category="throughput",
        coverage_key="structured_reuse_reduce_repeat_validation",
        confidence="medium",
    )


def codex_suggestion(task: str, status: str, meta: Dict[str, Any], events: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if os.environ.get("OPENCLAW_DISABLE_CODEX_SUGGESTIONS", "").strip() == "1":
        return None
    if should_skip_suggestion_pipeline(task, meta):
        return None
    snapshot_kind = str(meta.get("snapshot_kind", "")).strip()
    base_url = resolve_codex_base_url()
    if not base_url:
        return None
    prompt = textwrap.dedent(
        f"""
        你是运行日志建议代理。请基于本次任务日志，给出一条“对整个系统都成立”的建议。

        要求：
        1. 只关注效率提升、准确性提升、判因质量提升、阶段衔接优化。
        2. 不要提出本机系统安全、权限收紧、人工审批增强之类会拖慢效率的建议。
        3. 建议必须对整体流水线/任务系统兼容，不能只对当前故障局部成立、却会伤害其它阶段。
        4. 如果当前流程已经合理，也可以给“保持当前策略 + 下一步最值得优化的一点”。
        5. 只输出 JSON，不要 markdown。

        输入：
        - task: {task}
        - status: {status}
        - meta: {json.dumps(meta, ensure_ascii=False)}
        - recent_events: {json.dumps(events[-40:], ensure_ascii=False)}

        输出 JSON 格式：
        {{
          "headline": "一句短标题",
          "suggestion": "一条完整建议",
          "rationale": "为什么这条建议对整个系统都更稳妥",
          "category": "throughput|focus|accuracy|autonomy|handoff_quality",
          "scope": "适用范围",
          "not_applicable_when": "不适用边界",
          "expected_gain": "预期收益",
          "aggressiveness": "low|medium|high",
          "confidence": "low|medium|high"
        }}
        """
    ).strip()
    cmd = [
        "codex",
        "exec",
        "--dangerously-bypass-approvals-and-sandbox",
        "--skip-git-repo-check",
        "-C",
        str(workspace_root()),
        "-",
    ]
    env = os.environ.copy()
    env["OPENAI_BASE_URL"] = base_url
    env["BASE_URL"] = base_url
    try:
        proc = subprocess.run(cmd, input=prompt, text=True, capture_output=True, cwd=str(workspace_root()), env=env, timeout=120)
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    decoder = json.JSONDecoder()
    for idx, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            parsed, _ = decoder.raw_decode(text[idx:])
        except Exception:
            continue
        if isinstance(parsed, dict) and parsed.get("suggestion"):
            result = {key: value for key, value in parsed.items() if isinstance(key, str)}
            result["source"] = "codex"
            return result
    return None


def generate_suggestion(session_path: Path, status: str, extra_meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta = load_session_meta(session_path)
    merged_meta = dict(meta.get("meta", {}) if isinstance(meta.get("meta"), dict) else {})
    if extra_meta:
        merged_meta.update(extra_meta)
    normalized_decision_basis = normalize_finish_decision_basis(merged_meta)
    for key in ("decision", "outcome", "reason_code", "decision_reason", "noop_reason_code"):
        value = normalized_decision_basis.get(key)
        if value in ("", None):
            continue
        if key not in merged_meta or merged_meta.get(key) in ("", None):
            merged_meta[key] = value
    task = str(meta.get("task", "")).strip() or "task"
    run_id = str(meta.get("run_id", "")).strip()
    events = augment_events_with_finish_context(load_recent_events(session_path), merged_meta)
    if should_skip_suggestion_pipeline(task, merged_meta):
        return normalize_suggestion(
            session_path,
            task,
            run_id,
            status,
            merged_meta,
            events,
            fallback_suggestion(task, status, events, merged_meta),
        )
    if str(merged_meta.get("outcome", "")).strip() in {"noop", "deferred"}:
        return normalize_suggestion(
            session_path,
            task,
            run_id,
            status,
            merged_meta,
            events,
            fallback_suggestion(task, status, events, merged_meta),
        )
    suggestion = codex_suggestion(task, status, merged_meta, events)
    if suggestion:
        return normalize_suggestion(session_path, task, run_id, status, merged_meta, events, suggestion)
    return normalize_suggestion(
        session_path,
        task,
        run_id,
        status,
        merged_meta,
        events,
        fallback_suggestion(task, status, events, merged_meta),
    )


def finalize_session(session_path: Path, status: str, summary: str = "", extra_meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    session_meta = load_session_meta(session_path)
    task = str(session_meta.get("task", "")).strip() or "task"
    merged_meta = dict(session_meta.get("meta", {}) if isinstance(session_meta.get("meta"), dict) else {})
    if extra_meta:
        merged_meta.update(extra_meta)
    if should_skip_suggestion_pipeline(task, merged_meta):
        run_id = str(session_meta.get("run_id", "")).strip()
        events = augment_events_with_finish_context(load_recent_events(session_path), merged_meta)
        suggestion = normalize_suggestion(
            session_path,
            task,
            run_id,
            status,
            merged_meta,
            events,
            fallback_suggestion(task, status, events, merged_meta),
        )
        finish_context = {"status": status, "summary": summary, "suggestion_pipeline": "skipped"}
        finish_context.update(codex_failure_meta(extra_meta))
        finish_context.update(finish_event_meta(extra_meta))
        append_event(session_path, "info", "session finished", finish_context)
        return suggestion

    suggestion = generate_suggestion(session_path, status, extra_meta=extra_meta)
    append_suggestion(session_path, status, suggestion)
    covered = apply_resolution_updates_from_meta(extra_meta, active_time=now_utc())
    finish_context = {"status": status, "summary": summary, "covered_suggestion_fingerprints": covered}
    finish_context.update(codex_failure_meta(extra_meta))
    finish_context.update(finish_event_meta(extra_meta))
    resolution_coverage_aliases = unique_text_list(
        (
            list(finish_context.get("resolution_coverage_aliases", []))
            if isinstance(finish_context.get("resolution_coverage_aliases"), list)
            else []
        )
        + (
            list(finish_context.get("resolution_coverage_keys", []))
            if isinstance(finish_context.get("resolution_coverage_keys"), list)
            else []
        )
        + (
            list(suggestion.get("resolution_coverage_keys", []))
            if isinstance(suggestion.get("resolution_coverage_keys"), list)
            else []
        )
        + (
            list(suggestion.get("resolution_coverage_aliases", []))
            if isinstance(suggestion.get("resolution_coverage_aliases"), list)
            else []
        )
    )
    resolution_template_aliases = unique_text_list(
        (
            list(finish_context.get("resolution_template_aliases", []))
            if isinstance(finish_context.get("resolution_template_aliases"), list)
            else []
        )
        + (
            list(finish_context.get("resolution_template_ids", []))
            if isinstance(finish_context.get("resolution_template_ids"), list)
            else []
        )
        + (
            list(suggestion.get("resolution_template_ids", []))
            if isinstance(suggestion.get("resolution_template_ids"), list)
            else []
        )
        + (
            list(suggestion.get("resolution_template_aliases", []))
            if isinstance(suggestion.get("resolution_template_aliases"), list)
            else []
        )
    )
    append_event(
        session_path,
        "info",
        "session finished",
        {
            **finish_context,
            "coverage_key": str(suggestion.get("coverage_key", "")).strip(),
            "template_id": str(suggestion.get("template_id", "")).strip(),
            "coverage_families": unique_text_list(list(suggestion.get("coverage_families", [])))
            if isinstance(suggestion.get("coverage_families"), list)
            else [],
            "template_families": unique_text_list(list(suggestion.get("template_families", [])))
            if isinstance(suggestion.get("template_families"), list)
            else [],
            "resolution_coverage_aliases": resolution_coverage_aliases,
            "resolution_coverage_keys": list(resolution_coverage_aliases),
            "resolution_template_aliases": resolution_template_aliases,
            "resolution_template_ids": list(resolution_template_aliases),
        },
    )
    return suggestion


def should_skip_suggestion_pipeline(task: str, meta: Optional[Dict[str, Any]] = None) -> bool:
    if not isinstance(meta, dict):
        meta = {}
    snapshot_kind = str(meta.get("snapshot_kind", "")).strip()
    return bool(
        task.startswith("vuln_pipeline_self_iterate_")
        or task.startswith("target_collection_")
        or task in {"vuln_pipeline_tick", "vuln_pipeline_status", "vuln_pipeline_run_forever"}
        or snapshot_kind == "status_view"
        or snapshot_kind.startswith("self_iterate_")
    )


def append_suggestion(session_path: Path, status: str, suggestion: Dict[str, Any]) -> None:
    append_event(
        session_path,
        "info",
        "agent suggestion",
        {
            "status": status,
            "headline": suggestion.get("headline", ""),
            "suggestion": suggestion.get("suggestion", ""),
            "rationale": suggestion.get("rationale", ""),
            "source": suggestion.get("source", ""),
            "record": suggestion,
        },
    )
    publish_suggestion_feed(session_path, suggestion)


def cmd_start(args: argparse.Namespace) -> int:
    meta = parse_json_text(args.meta_json, {})
    session = create_session(args.task, run_id=args.run_id, meta=meta)
    print(session)
    return 0


def cmd_event(args: argparse.Namespace) -> int:
    context = parse_json_text(args.context_json, {})
    append_event(Path(args.session), args.level, args.message, context=context or None)
    return 0


def cmd_finalize(args: argparse.Namespace) -> int:
    extra_meta = parse_json_text(args.meta_json, {})
    if not isinstance(extra_meta, dict):
        extra_meta = {}
    covered_fingerprints = normalize_fingerprint_list(args.covered_fingerprints)
    if covered_fingerprints:
        extra_meta["covered_suggestion_fingerprints"] = covered_fingerprints
    if args.covered_by:
        extra_meta["covered_by"] = args.covered_by
    if args.covered_notes:
        extra_meta["covered_notes"] = args.covered_notes
    if args.covered_actor:
        extra_meta["covered_actor"] = args.covered_actor
    features = normalize_fingerprint_list(args.implemented_features)
    if features:
        extra_meta["implemented_features"] = features
    if args.compatibility_notes:
        extra_meta["compatibility_notes"] = args.compatibility_notes
    suggestion = finalize_session(Path(args.session), args.status, summary=args.summary, extra_meta=extra_meta or None)
    print(json.dumps(suggestion, ensure_ascii=False))
    return 0


def cmd_board(args: argparse.Namespace) -> int:
    path = write_suggestion_board(window_days=args.window_days)
    print(path)
    return 0


def cmd_resolve(args: argparse.Namespace) -> int:
    path = mark_suggestion_resolution(
        args.fingerprint,
        resolution_status=args.status,
        covered_by=args.covered_by,
        notes=args.notes,
        actor=args.actor,
        implemented_features=normalize_fingerprint_list(args.implemented_features),
        compatibility_notes=args.compatibility_notes,
    )
    print(path)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    item = sub.add_parser("start")
    item.add_argument("--task", required=True)
    item.add_argument("--run-id", default="")
    item.add_argument("--meta-json", default="")
    item.set_defaults(func=cmd_start)

    item = sub.add_parser("event")
    item.add_argument("--session", required=True)
    item.add_argument("--level", default="info")
    item.add_argument("--message", required=True)
    item.add_argument("--context-json", default="")
    item.set_defaults(func=cmd_event)

    item = sub.add_parser("finalize")
    item.add_argument("--session", required=True)
    item.add_argument("--status", default="ok")
    item.add_argument("--summary", default="")
    item.add_argument("--meta-json", default="")
    item.add_argument("--covered-fingerprints", default="")
    item.add_argument("--covered-by", default="")
    item.add_argument("--covered-notes", default="")
    item.add_argument("--covered-actor", default="")
    item.add_argument("--implemented-features", default="")
    item.add_argument("--compatibility-notes", default="")
    item.set_defaults(func=cmd_finalize)

    item = sub.add_parser("board")
    item.add_argument("--window-days", type=int, default=30)
    item.set_defaults(func=cmd_board)

    item = sub.add_parser("resolve")
    item.add_argument("--fingerprint", required=True)
    item.add_argument("--status", required=True)
    item.add_argument("--covered-by", default="")
    item.add_argument("--notes", default="")
    item.add_argument("--actor", default="system")
    item.add_argument("--implemented-features", default="")
    item.add_argument("--compatibility-notes", default="")
    item.set_defaults(func=cmd_resolve)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
