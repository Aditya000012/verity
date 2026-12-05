"""Reproducible synthetic workload generation and multi-stage benchmarking for VERITY."""

from verity.benchmark.generator import (
    SyntheticConversationSpec,
    build_workload_jsonl_batches,
    generate_synthetic_conversation_dict,
    iter_workload_jsonl_batches,
)
from verity.benchmark.models import (
    BenchmarkReport,
    ConcurrencyExperimentResult,
    EnvironmentMetadata,
    LatencyStats,
    MemoryStats,
    StageMetrics,
    WorkloadConfig,
)
from verity.benchmark.runner import (
    collect_environment_metadata,
    measure_concurrency_scaling,
    run_benchmark,
)

__all__ = [
    "BenchmarkReport",
    "ConcurrencyExperimentResult",
    "EnvironmentMetadata",
    "LatencyStats",
    "MemoryStats",
    "StageMetrics",
    "SyntheticConversationSpec",
    "WorkloadConfig",
    "build_workload_jsonl_batches",
    "collect_environment_metadata",
    "generate_synthetic_conversation_dict",
    "iter_workload_jsonl_batches",
    "measure_concurrency_scaling",
    "run_benchmark",
]
