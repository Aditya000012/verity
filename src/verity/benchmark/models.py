"""Structured Pydantic models for VERITY Phase 4 performance benchmarks."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator


class WorkloadConfig(BaseModel):
    """Deterministic configuration for synthetic voice-conversation workload generation."""

    model_config = ConfigDict(extra="forbid")

    size: int = Field(default=1000, ge=1)
    batch_size: int = Field(default=500, ge=1, le=10_000)
    seed: int = Field(default=42)
    min_turns: int = Field(default=3, ge=1, le=100)
    max_turns: int = Field(default=10, ge=1, le=100)
    clean_ratio: float = Field(default=0.45, ge=0.0, le=1.0)
    violation_ratio: float = Field(default=0.35, ge=0.0, le=1.0)
    multi_violation_ratio: float = Field(default=0.15, ge=0.0, le=1.0)
    anomaly_ratio: float = Field(default=0.05, ge=0.0, le=1.0)
    rejected_ratio: float = Field(default=0.0, ge=0.0, le=0.5)
    domain_weights: dict[str, float] = Field(
        default_factory=lambda: {
            "collections": 0.55,
            "customer_support": 0.30,
            "general": 0.15,
        }
    )

    @model_validator(mode="after")
    def _validate_ratios_and_bounds(self) -> "WorkloadConfig":
        if self.min_turns > self.max_turns:
            raise ValueError("min_turns cannot exceed max_turns.")
        ratio_sum = (
            self.clean_ratio
            + self.violation_ratio
            + self.multi_violation_ratio
            + self.anomaly_ratio
        )
        if abs(ratio_sum - 1.0) > 1e-6:
            raise ValueError(
                "clean_ratio + violation_ratio + multi_violation_ratio + anomaly_ratio "
                f"must sum to 1.0 (got {ratio_sum:.6f})."
            )
        if not self.domain_weights or any(w <= 0 for w in self.domain_weights.values()):
            raise ValueError("domain_weights must be a non-empty mapping of positive weights.")
        return self


class LatencyStats(BaseModel):
    """Explicitly scoped latency distribution statistics (in milliseconds)."""

    model_config = ConfigDict(extra="forbid")

    sample_count: int = Field(ge=0)
    granularity: str
    mean_ms: float = Field(ge=0.0)
    p50_ms: float | None = Field(default=None, ge=0.0)
    p95_ms: float | None = Field(default=None, ge=0.0)
    p99_ms: float | None = Field(default=None, ge=0.0)
    min_ms: float | None = Field(default=None, ge=0.0)
    max_ms: float | None = Field(default=None, ge=0.0)


class MemoryStats(BaseModel):
    """Heap (`tracemalloc`) and process RSS measurements for a benchmark stage."""

    model_config = ConfigDict(extra="forbid")

    tracemalloc_current_bytes: int | None = Field(default=None, ge=0)
    tracemalloc_peak_bytes: int | None = Field(default=None, ge=0)
    process_rss_bytes: int | None = Field(default=None, ge=0)
    process_peak_rss_bytes: int | None = Field(default=None, ge=0)
    measurement_method: str


class StageMetrics(BaseModel):
    """Measured timing, throughput, latency, memory, and outcome counters for one stage."""

    model_config = ConfigDict(extra="forbid")

    stage_name: str
    conversations_processed: int = Field(ge=0)
    batches_processed: int = Field(ge=0)
    elapsed_seconds: float = Field(ge=0.0)
    throughput_conv_per_sec: float = Field(ge=0.0)
    avg_ms_per_conversation: float = Field(ge=0.0)
    latency: LatencyStats
    memory: MemoryStats
    accepted_count: int = Field(default=0, ge=0)
    rejected_count: int = Field(default=0, ge=0)
    findings_count: int = Field(default=0, ge=0)
    evaluation_errors_count: int = Field(default=0, ge=0)
    events_checked: int = Field(default=0, ge=0)
    db_size_bytes: int | None = Field(default=None, ge=0)
    integrity_verified: bool | None = None
    errors: list[str] = Field(default_factory=list)


class ConcurrencyExperimentResult(BaseModel):
    """Measured SQLite concurrency and contention experiment output."""

    model_config = ConfigDict(extra="forbid")

    experiment_name: str
    writers: int = Field(ge=0)
    readers: int = Field(ge=0)
    conversations_targeted: int = Field(ge=0)
    batches_submitted: int = Field(ge=0)
    elapsed_seconds: float = Field(ge=0.0)
    throughput_conv_per_sec: float = Field(ge=0.0)
    succeeded_writes: int = Field(ge=0)
    lock_or_storage_errors: int = Field(default=0, ge=0)
    reads_completed: int = Field(default=0, ge=0)
    read_throughput_qps: float = Field(default=0.0, ge=0.0)
    read_errors: int = Field(default=0, ge=0)
    chain_valid_after: bool
    notes: str


class EnvironmentMetadata(BaseModel):
    """Honest runtime hardware/software metadata (unavailable fields set to None)."""

    model_config = ConfigDict(extra="forbid")

    verity_version: str
    git_commit: str | None = None
    python_version: str
    os_platform: str
    machine_arch: str
    cpu_model: str | None = None
    cpu_logical_count: int | None = Field(default=None, ge=1)
    measured_at_utc: str


class BenchmarkReport(BaseModel):
    """Complete machine-readable Phase 4 benchmark report."""

    model_config = ConfigDict(extra="forbid")

    environment: EnvironmentMetadata
    workload_config: WorkloadConfig
    policy_packs_used: list[dict[str, str]]
    persist_enabled: bool
    verify_enabled: bool
    stages: dict[str, StageMetrics]
    concurrency: list[ConcurrencyExperimentResult] = Field(default_factory=list)
    db_path: str | None = None
    report_path: str | None = None
    summary: dict[str, Any] = Field(default_factory=dict)


class RecoveryBenchmarkResult(BaseModel):
    """Measured mid-stream interruption, backlog, restart, and recovery performance."""

    model_config = ConfigDict(extra="forbid")

    total_records: int = Field(ge=0)
    interrupted_after_records: int = Field(ge=0)
    backlog_records: int = Field(ge=0)
    interrupt_elapsed_seconds: float = Field(ge=0.0)
    recovery_elapsed_seconds: float = Field(ge=0.0)
    recovered_calls: int = Field(ge=0)
    duplicate_audits: int = Field(ge=0)
    final_chain_valid: bool
    db_size_bytes: int = Field(ge=0)


class ExtendedBenchmarkReport(BaseModel):
    """Extended Phase 3 benchmark covering normalization, reconstruction, streaming, and recovery."""

    model_config = ConfigDict(extra="forbid")

    environment: EnvironmentMetadata
    workload_config: WorkloadConfig
    policy_packs_used: list[dict[str, str]]
    stages: dict[str, StageMetrics]
    recovery: RecoveryBenchmarkResult | None = None
    concurrency: list[ConcurrencyExperimentResult] = Field(default_factory=list)
    capacity_analysis: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
