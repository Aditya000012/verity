"""Reproducible multi-stage benchmark and SQLite concurrency runner."""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
import ctypes
import ctypes.wintypes
from datetime import datetime, timezone
import math
import os
from pathlib import Path
import platform
import subprocess
import sys
from time import perf_counter
import tracemalloc
from typing import Any

from verity import __version__
from verity.benchmark.generator import iter_workload_jsonl_batches
from verity.benchmark.models import (
    BenchmarkReport,
    ConcurrencyExperimentResult,
    EnvironmentMetadata,
    ExtendedBenchmarkReport,
    LatencyStats,
    MemoryStats,
    RecoveryBenchmarkResult,
    StageMetrics,
    WorkloadConfig,
)
from verity.detection.context import PreparedConversation
from verity.detection.evaluator import audit_batch
from verity.ingestion.models import IngestionLimits
from verity.ingestion.validator import validate_and_ingest_bytes
from verity.normalization.normalizer import normalize_conversation
from verity.policies.models import PolicyPack
from verity.storage.models import StorageError
from verity.storage.repository import AuditRepository
from verity.streaming import (
    ConversationReconstructor,
    IncrementalJsonlReader,
    StreamResourceLimits,
    stream_jsonl_file,
)


class _PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.wintypes.DWORD),
        ("PageFaultCount", ctypes.wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


def _read_process_rss_bytes() -> tuple[int | None, int | None, str]:
    """Read current and peak process RSS using OS APIs without external dependencies."""
    if sys.platform == "win32":
        try:
            k32 = ctypes.WinDLL("kernel32")
            k32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
            fn = k32.K32GetProcessMemoryInfo
            fn.argtypes = [
                ctypes.wintypes.HANDLE,
                ctypes.POINTER(_PROCESS_MEMORY_COUNTERS_EX),
                ctypes.wintypes.DWORD,
            ]
            fn.restype = ctypes.wintypes.BOOL
            handle = k32.GetCurrentProcess()
            counters = _PROCESS_MEMORY_COUNTERS_EX()
            counters.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS_EX)
            ok = fn(handle, ctypes.byref(counters), counters.cb)
            if ok:
                return (
                    int(counters.WorkingSetSize),
                    int(counters.PeakWorkingSetSize),
                    "tracemalloc+win32_K32GetProcessMemoryInfo",
                )
        except Exception:
            pass
    else:
        try:
            import resource

            ru = resource.getrusage(resource.RUSAGE_SELF)
            rss_bytes = int(ru.ru_maxrss) * (1 if sys.platform == "darwin" else 1024)
            return None, rss_bytes, "tracemalloc+posix_rusage"
        except Exception:
            pass
    return None, None, "tracemalloc_only"


def _measure_sqlite_footprint_bytes(db_path: Path | None) -> int | None:
    if db_path is None:
        return None
    total = 0
    found = False
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists():
            total += p.stat().st_size
            found = True
    return total if found else 0


def _detect_git_commit() -> str | None:
    try:
        repo_root = Path(__file__).resolve().parents[3]
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return None


def _detect_cpu_model() -> str | None:
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if isinstance(val, str) and val.strip():
                    return val.strip()
        except Exception:
            pass
    proc = platform.processor().strip()
    return proc or None


def collect_environment_metadata() -> EnvironmentMetadata:
    """Gather factual runtime metadata; mark unavailable fields as None."""
    return EnvironmentMetadata(
        verity_version=__version__,
        git_commit=_detect_git_commit(),
        python_version=platform.python_version(),
        os_platform=f"{platform.system()} {platform.release()} ({platform.version()})",
        machine_arch=platform.machine(),
        cpu_model=_detect_cpu_model(),
        cpu_logical_count=os.cpu_count(),
        measured_at_utc=datetime.now(timezone.utc).isoformat(),
    )


def _percentile_sorted(sorted_vals: list[float], pct: float) -> float:
    n = len(sorted_vals)
    if n == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (n - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_vals[lo]
    frac = rank - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def _build_latency_stats(
    samples_ms: list[float],
    *,
    granularity: str,
    include_percentiles: bool,
) -> LatencyStats:
    if not samples_ms:
        return LatencyStats(
            sample_count=0,
            granularity=granularity,
            mean_ms=0.0,
        )
    s = sorted(samples_ms)
    mean_val = sum(s) / len(s)
    if not include_percentiles:
        return LatencyStats(
            sample_count=len(s),
            granularity=granularity,
            mean_ms=round(mean_val, 4),
            min_ms=round(s[0], 4),
            max_ms=round(s[-1], 4),
        )
    return LatencyStats(
        sample_count=len(s),
        granularity=granularity,
        mean_ms=round(mean_val, 4),
        p50_ms=round(_percentile_sorted(s, 50.0), 4),
        p95_ms=round(_percentile_sorted(s, 95.0), 4),
        p99_ms=round(_percentile_sorted(s, 99.0), 4),
        min_ms=round(s[0], 4),
        max_ms=round(s[-1], 4),
    )


def run_benchmark(
    config: WorkloadConfig,
    packs: Sequence[PolicyPack],
    *,
    db_path: Path | None = None,
    persist: bool = True,
    verify: bool = True,
    include_concurrency: bool = False,
    limits: IngestionLimits | None = None,
) -> BenchmarkReport:
    """Execute a reproducible multi-stage benchmark across ingestion, evaluation, persistence, and verification."""
    if verify and not persist:
        raise ValueError("Verification stage requires persistence to be enabled.")

    env = collect_environment_metadata()
    active_limits = limits or IngestionLimits(
        max_upload_bytes=max(10 * 1024 * 1024, config.batch_size * 32 * 1024),
        max_records_per_batch=max(10_000, config.batch_size),
    )

    repo: AuditRepository | None = None
    if persist:
        if db_path is None:
            raise ValueError("db_path must be provided when persist=True.")
        if db_path.exists():
            db_path.unlink()
        for side_suffix in ("-wal", "-shm"):
            sp = Path(f"{db_path}{side_suffix}")
            if sp.exists():
                sp.unlink()
        repo = AuditRepository(db_path)
        repo.ensure_initialized()

    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()

    baseline_rss_bytes, baseline_peak_rss_bytes, rss_method = _read_process_rss_bytes()

    ingest_elapsed = 0.0
    ingest_samples_ms: list[float] = []
    ingest_peak_tm = 0
    ingest_cur_tm = 0
    ingest_peak_rss: int | None = None
    ingest_cur_rss: int | None = None
    accepted_total = 0
    rejected_total = 0
    ingest_errors: list[str] = []

    eval_elapsed = 0.0
    eval_samples_ms: list[float] = []
    eval_peak_tm = 0
    eval_cur_tm = 0
    eval_peak_rss: int | None = None
    eval_cur_rss: int | None = None
    findings_total = 0
    eval_errors_total = 0
    eval_error_msgs: list[str] = []

    persist_elapsed = 0.0
    persist_batch_samples_ms: list[float] = []
    persist_peak_tm = 0
    persist_cur_tm = 0
    persist_peak_rss: int | None = None
    persist_cur_rss: int | None = None
    persist_errors: list[str] = []

    batches_count = 0
    total_convs_processed = 0

    def _update_rss(
        prev_cur: int | None, prev_peak: int | None
    ) -> tuple[int | None, int | None, str]:
        cur, pk, meth = _read_process_rss_bytes()
        next_cur = cur if cur is not None else prev_cur
        if pk is not None:
            next_peak = pk if prev_peak is None else max(prev_peak, pk)
        else:
            next_peak = prev_peak
        return next_cur, next_peak, meth

    try:
        for batch_idx, raw_bytes, _specs in iter_workload_jsonl_batches(config):
            batches_count += 1

            # --- Stage A: Input loading & ingestion validation ---
            tracemalloc.reset_peak()
            t0 = perf_counter()
            val_res = validate_and_ingest_bytes(
                raw_bytes,
                source_name=f"synthetic_batch_{batch_idx:04d}.jsonl",
                boundary_id="verity-benchmark-boundary",
                normalizer=normalize_conversation,
                limits=active_limits,
                record_timings_ms=ingest_samples_ms,
            )
            ingest_elapsed += perf_counter() - t0
            tm_cur, tm_pk = tracemalloc.get_traced_memory()
            ingest_cur_tm = tm_cur
            ingest_peak_tm = max(ingest_peak_tm, tm_pk)
            ingest_cur_rss, ingest_peak_rss, rss_method = _update_rss(
                ingest_cur_rss, ingest_peak_rss
            )
            total_convs_processed += val_res.total_records
            accepted_total += val_res.accepted_count
            rejected_total += val_res.rejected_count

            # --- Stage B: Policy evaluation (without persistence) ---
            tracemalloc.reset_peak()
            t0 = perf_counter()
            batch_audit = audit_batch(
                val_res,
                packs,
                record_timings_ms=eval_samples_ms,
            )
            eval_elapsed += perf_counter() - t0
            tm_cur, tm_pk = tracemalloc.get_traced_memory()
            eval_cur_tm = tm_cur
            eval_peak_tm = max(eval_peak_tm, tm_pk)
            eval_cur_rss, eval_peak_rss, rss_method = _update_rss(
                eval_cur_rss, eval_peak_rss
            )
            findings_total += batch_audit.total_findings
            eval_errors_total += batch_audit.total_evaluation_errors
            if batch_audit.total_evaluation_errors > 0:
                eval_error_msgs.append(
                    f"batch_{batch_idx:04d} had {batch_audit.total_evaluation_errors} rule error(s)"
                )

            # --- Stage C: SQLite persistence ---
            if repo is not None:
                tracemalloc.reset_peak()
                t0 = perf_counter()
                try:
                    repo.save_batch_audit(batch_audit)
                except StorageError as exc:
                    persist_errors.append(f"batch_{batch_idx:04d}: {exc}")
                dt_c = perf_counter() - t0
                persist_elapsed += dt_c
                persist_batch_samples_ms.append(dt_c * 1000.0)
                tm_cur, tm_pk = tracemalloc.get_traced_memory()
                persist_cur_tm = tm_cur
                persist_peak_tm = max(persist_peak_tm, tm_pk)
                persist_cur_rss, persist_peak_rss, rss_method = _update_rss(
                    persist_cur_rss, persist_peak_rss
                )

        # --- Stage D: Audit-log & relational commitment verification ---
        verify_elapsed = 0.0
        verify_cur_tm = 0
        verify_peak_tm = 0
        verify_cur_rss: int | None = None
        verify_peak_rss: int | None = None
        verify_events_checked = 0
        integrity_verified: bool | None = None
        verify_errors: list[str] = []

        if repo is not None and verify:
            tracemalloc.reset_peak()
            t0 = perf_counter()
            try:
                ver_res = repo.verify_audit_log()
                verify_events_checked = ver_res.events_checked
                integrity_verified = ver_res.valid
                if not ver_res.valid:
                    verify_errors.append(
                        f"{ver_res.failure_category}: {ver_res.message}"
                    )
            except StorageError as exc:
                integrity_verified = False
                verify_errors.append(str(exc))
            verify_elapsed = perf_counter() - t0
            verify_cur_tm, verify_peak_tm = tracemalloc.get_traced_memory()
            verify_cur_rss, verify_peak_rss, rss_method = _update_rss(
                verify_cur_rss, verify_peak_rss
            )
    finally:
        if not was_tracing:
            tracemalloc.stop()

    db_size = _measure_sqlite_footprint_bytes(db_path if persist else None)

    def _tps(count: int, elapsed: float) -> float:
        return round(count / elapsed, 2) if elapsed > 0 and count > 0 else 0.0

    def _avg_ms(count: int, elapsed: float) -> float:
        return round((elapsed * 1000.0) / count, 4) if count > 0 else 0.0

    stages: dict[str, StageMetrics] = {
        "ingestion": StageMetrics(
            stage_name="ingestion",
            conversations_processed=total_convs_processed,
            batches_processed=batches_count,
            elapsed_seconds=round(ingest_elapsed, 6),
            throughput_conv_per_sec=_tps(total_convs_processed, ingest_elapsed),
            avg_ms_per_conversation=_avg_ms(total_convs_processed, ingest_elapsed),
            latency=_build_latency_stats(
                ingest_samples_ms,
                granularity="per_conversation",
                include_percentiles=True,
            ),
            memory=MemoryStats(
                tracemalloc_current_bytes=ingest_cur_tm,
                tracemalloc_peak_bytes=ingest_peak_tm,
                process_rss_bytes=ingest_cur_rss,
                process_peak_rss_bytes=ingest_peak_rss,
                measurement_method=rss_method,
            ),
            accepted_count=accepted_total,
            rejected_count=rejected_total,
            errors=ingest_errors,
        ),
        "evaluation": StageMetrics(
            stage_name="evaluation",
            conversations_processed=accepted_total,
            batches_processed=batches_count,
            elapsed_seconds=round(eval_elapsed, 6),
            throughput_conv_per_sec=_tps(accepted_total, eval_elapsed),
            avg_ms_per_conversation=_avg_ms(accepted_total, eval_elapsed),
            latency=_build_latency_stats(
                eval_samples_ms,
                granularity="per_conversation",
                include_percentiles=True,
            ),
            memory=MemoryStats(
                tracemalloc_current_bytes=eval_cur_tm,
                tracemalloc_peak_bytes=eval_peak_tm,
                process_rss_bytes=eval_cur_rss,
                process_peak_rss_bytes=eval_peak_rss,
                measurement_method=rss_method,
            ),
            accepted_count=accepted_total,
            findings_count=findings_total,
            evaluation_errors_count=eval_errors_total,
            errors=eval_error_msgs,
        ),
    }

    if persist:
        stages["persistence"] = StageMetrics(
            stage_name="persistence",
            conversations_processed=accepted_total,
            batches_processed=batches_count,
            elapsed_seconds=round(persist_elapsed, 6),
            throughput_conv_per_sec=_tps(accepted_total, persist_elapsed),
            avg_ms_per_conversation=_avg_ms(accepted_total, persist_elapsed),
            latency=_build_latency_stats(
                persist_batch_samples_ms,
                granularity="per_batch",
                include_percentiles=len(persist_batch_samples_ms) >= 2,
            ),
            memory=MemoryStats(
                tracemalloc_current_bytes=persist_cur_tm,
                tracemalloc_peak_bytes=persist_peak_tm,
                process_rss_bytes=persist_cur_rss,
                process_peak_rss_bytes=persist_peak_rss,
                measurement_method=rss_method,
            ),
            accepted_count=accepted_total,
            rejected_count=rejected_total,
            findings_count=findings_total,
            db_size_bytes=db_size,
            errors=persist_errors,
        )

    if persist and verify:
        stages["verification"] = StageMetrics(
            stage_name="verification",
            conversations_processed=accepted_total,
            batches_processed=batches_count,
            elapsed_seconds=round(verify_elapsed, 6),
            throughput_conv_per_sec=_tps(accepted_total, verify_elapsed),
            avg_ms_per_conversation=_avg_ms(accepted_total, verify_elapsed),
            latency=_build_latency_stats(
                [verify_elapsed * 1000.0],
                granularity="full_verification",
                include_percentiles=False,
            ),
            memory=MemoryStats(
                tracemalloc_current_bytes=verify_cur_tm,
                tracemalloc_peak_bytes=verify_peak_tm,
                process_rss_bytes=verify_cur_rss,
                process_peak_rss_bytes=verify_peak_rss,
                measurement_method=rss_method,
            ),
            events_checked=verify_events_checked,
            db_size_bytes=db_size,
            integrity_verified=integrity_verified,
            errors=verify_errors,
        )

    e2e_elapsed = ingest_elapsed + eval_elapsed + (persist_elapsed if persist else 0.0) + (
        verify_elapsed if (persist and verify) else 0.0
    )
    overall_peak_tm = max(
        ingest_peak_tm, eval_peak_tm, persist_peak_tm, verify_peak_tm
    )
    rss_peaks = [
        p for p in (ingest_peak_rss, eval_peak_rss, persist_peak_rss, verify_peak_rss) if p is not None
    ]
    overall_peak_rss = max(rss_peaks) if rss_peaks else None

    stages["end_to_end"] = StageMetrics(
        stage_name="end_to_end",
        conversations_processed=total_convs_processed,
        batches_processed=batches_count,
        elapsed_seconds=round(e2e_elapsed, 6),
        throughput_conv_per_sec=_tps(total_convs_processed, e2e_elapsed),
        avg_ms_per_conversation=_avg_ms(total_convs_processed, e2e_elapsed),
        latency=_build_latency_stats(
            [e2e_elapsed * 1000.0],
            granularity="full_pipeline",
            include_percentiles=False,
        ),
        memory=MemoryStats(
            tracemalloc_current_bytes=verify_cur_tm if verify else persist_cur_tm or eval_cur_tm,
            tracemalloc_peak_bytes=overall_peak_tm,
            process_rss_bytes=verify_cur_rss or persist_cur_rss or eval_cur_rss,
            process_peak_rss_bytes=overall_peak_rss,
            measurement_method=rss_method,
        ),
        accepted_count=accepted_total,
        rejected_count=rejected_total,
        findings_count=findings_total,
        evaluation_errors_count=eval_errors_total,
        events_checked=verify_events_checked,
        db_size_bytes=db_size,
        integrity_verified=integrity_verified,
        errors=ingest_errors + eval_error_msgs + persist_errors + verify_errors,
    )

    concurrency_results: list[ConcurrencyExperimentResult] = []
    if include_concurrency and db_path is not None:
        conc_dir = db_path.parent
        concurrency_results = measure_concurrency_scaling(
            packs,
            base_dir=conc_dir,
            total_conversations=1000,
            batch_size=25,
            seed=config.seed + 10_000,
        )

    pack_meta = [
        {
            "pack_id": p.pack_id,
            "version": p.version,
            "domain": p.domain,
            "jurisdiction": p.jurisdiction,
        }
        for p in packs
    ]
    return BenchmarkReport(
        environment=env,
        workload_config=config,
        policy_packs_used=pack_meta,
        persist_enabled=persist,
        verify_enabled=verify,
        stages=stages,
        concurrency=concurrency_results,
        db_path=str(db_path) if persist and db_path is not None else None,
        summary={
            "total_conversations": total_convs_processed,
            "batches": batches_count,
            "e2e_seconds": round(e2e_elapsed, 4),
            "e2e_throughput_conv_per_sec": _tps(total_convs_processed, e2e_elapsed),
            "findings_count": findings_total,
            "findings_per_conversation": round(findings_total / accepted_total, 4) if accepted_total > 0 else 0.0,
            "error_rate": round(eval_errors_total / accepted_total, 6) if accepted_total > 0 else 0.0,
            "integrity_verified": integrity_verified,
            "db_size_bytes": db_size,
            "baseline_process_rss_bytes": baseline_rss_bytes,
            "peak_process_rss_bytes": overall_peak_rss if overall_peak_rss is not None else baseline_peak_rss_bytes,
            "tracemalloc_peak_bytes": overall_peak_tm,
        },
    )


def measure_concurrency_scaling(
    packs: Sequence[PolicyPack],
    *,
    base_dir: Path,
    total_conversations: int = 1000,
    batch_size: int = 25,
    seed: int = 1042,
) -> list[ConcurrencyExperimentResult]:
    """Measure SQLite WAL behavior under sequential baseline, active readers, and 4 writers."""
    cfg = WorkloadConfig(
        size=total_conversations,
        batch_size=batch_size,
        seed=seed,
    )
    pre_evaluated = []
    for batch_idx, raw_bytes, _ in iter_workload_jsonl_batches(cfg):
        val = validate_and_ingest_bytes(
            raw_bytes,
            source_name=f"conc_{batch_idx:04d}.jsonl",
            normalizer=normalize_conversation,
        )
        pre_evaluated.append(audit_batch(val, packs))

    results: list[ConcurrencyExperimentResult] = []
    base_dir.mkdir(parents=True, exist_ok=True)

    # Experiment 0: 1 sequential writer baseline on the exact same batch set
    db_seq = base_dir / "conc_1_writer_seq.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_seq}{suffix}")
        if p.exists():
            p.unlink()
    repo_seq = AuditRepository(db_seq)
    repo_seq.ensure_initialized()

    t0 = perf_counter()
    seq_outcomes: list[bool] = []
    for item in pre_evaluated:
        try:
            repo_seq.save_batch_audit(item)
            seq_outcomes.append(True)
        except StorageError:
            seq_outcomes.append(False)
    dt_seq = perf_counter() - t0
    seq_convs_ok = sum(
        len(b.conversation_results) for b, ok in zip(pre_evaluated, seq_outcomes) if ok
    )
    ver_seq = repo_seq.verify_audit_log()
    results.append(
        ConcurrencyExperimentResult(
            experiment_name="wal_1_writer_sequential",
            writers=1,
            readers=0,
            conversations_targeted=total_conversations,
            batches_submitted=len(pre_evaluated),
            elapsed_seconds=round(dt_seq, 6),
            throughput_conv_per_sec=round(seq_convs_ok / dt_seq, 2) if dt_seq > 0 else 0.0,
            succeeded_writes=sum(1 for x in seq_outcomes if x),
            lock_or_storage_errors=sum(1 for x in seq_outcomes if not x),
            reads_completed=0,
            read_throughput_qps=0.0,
            read_errors=0,
            chain_valid_after=ver_seq.valid,
            notes=f"Sequential 1-writer WAL baseline ({len(pre_evaluated)} batches of {batch_size} convs).",
        )
    )

    # Experiment 1: 1 writer + 4 concurrent WAL readers
    db_rw = base_dir / "conc_readers_writer.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_rw}{suffix}")
        if p.exists():
            p.unlink()
    repo_rw = AuditRepository(db_rw)
    repo_rw.ensure_initialized()

    stop_readers = False
    read_counts = [0, 0, 0, 0]
    read_errs = [0, 0, 0, 0]

    def _reader_loop(slot: int) -> None:
        while not stop_readers:
            try:
                _ = repo_rw.list_audit_runs(limit=10)
                read_counts[slot] += 1
            except StorageError:
                read_errs[slot] += 1

    t0 = perf_counter()
    rw_outcomes: list[bool] = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        reader_futs = [pool.submit(_reader_loop, i) for i in range(4)]
        try:
            for item in pre_evaluated:
                try:
                    repo_rw.save_batch_audit(item)
                    rw_outcomes.append(True)
                except StorageError:
                    rw_outcomes.append(False)
        finally:
            stop_readers = True
            for fut in reader_futs:
                fut.result()
    dt_rw = perf_counter() - t0
    rw_convs_ok = sum(
        len(b.conversation_results) for b, ok in zip(pre_evaluated, rw_outcomes) if ok
    )
    total_reads = sum(read_counts)
    ver_rw = repo_rw.verify_audit_log()
    results.append(
        ConcurrencyExperimentResult(
            experiment_name="wal_1_writer_4_readers",
            writers=1,
            readers=4,
            conversations_targeted=total_conversations,
            batches_submitted=len(pre_evaluated),
            elapsed_seconds=round(dt_rw, 6),
            throughput_conv_per_sec=round(rw_convs_ok / dt_rw, 2) if dt_rw > 0 else 0.0,
            succeeded_writes=sum(1 for x in rw_outcomes if x),
            lock_or_storage_errors=sum(1 for x in rw_outcomes if not x),
            reads_completed=total_reads,
            read_throughput_qps=round(total_reads / dt_rw, 2) if dt_rw > 0 else 0.0,
            read_errors=sum(read_errs),
            chain_valid_after=ver_rw.valid,
            notes=f"1 WAL writer + 4 concurrent polling readers ({len(pre_evaluated)} batches; includes threadpool lifecycle).",
        )
    )

    # Experiment 2: 4 concurrent writers competing on the same SQLite DB
    db_mw = base_dir / "conc_4_writers.db"
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_mw}{suffix}")
        if p.exists():
            p.unlink()
    repo_mw = AuditRepository(db_mw)
    repo_mw.ensure_initialized()

    def _write_one(item: Any) -> bool:
        try:
            repo_mw.save_batch_audit(item)
            return True
        except StorageError:
            return False

    t0 = perf_counter()
    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(_write_one, pre_evaluated))
    dt_mw = perf_counter() - t0
    mw_ok = sum(1 for x in outcomes if x)
    mw_err = len(outcomes) - mw_ok
    mw_convs_ok = sum(
        len(b.conversation_results) for b, ok in zip(pre_evaluated, outcomes) if ok
    )
    ver_mw = repo_mw.verify_audit_log()
    results.append(
        ConcurrencyExperimentResult(
            experiment_name="wal_4_concurrent_writers",
            writers=4,
            readers=0,
            conversations_targeted=total_conversations,
            batches_submitted=len(pre_evaluated),
            elapsed_seconds=round(dt_mw, 6),
            throughput_conv_per_sec=round(mw_convs_ok / dt_mw, 2) if dt_mw > 0 else 0.0,
            succeeded_writes=mw_ok,
            lock_or_storage_errors=mw_err,
            reads_completed=0,
            read_throughput_qps=0.0,
            read_errors=0,
            chain_valid_after=ver_mw.valid,
            notes=f"4 writer threads serialized via SQLite BEGIN IMMEDIATE across {len(pre_evaluated)} batches (includes threadpool lifecycle).",
        )
    )

    for cleanup_db in (db_seq, db_rw, db_mw):
        for suffix in ("", "-wal", "-shm"):
            cp = Path(f"{cleanup_db}{suffix}")
            if cp.exists():
                cp.unlink()

    return results


def total_convs_processed_ok(batches: Sequence[Any], succeeded_batches: int) -> int:
    return sum(len(b.conversation_results) for b in batches[:succeeded_batches])


def run_extended_system_benchmark(
    config: WorkloadConfig,
    packs: Sequence[PolicyPack],
    *,
    work_dir: Path,
    include_streaming: bool = True,
    include_recovery: bool = True,
    include_concurrency: bool = False,
) -> ExtendedBenchmarkReport:
    """Measure complete pipeline: ingestion, normalization, reconstruction, evaluation, persistence, verification, streaming, and recovery."""
    work_dir.mkdir(parents=True, exist_ok=True)
    batch_db = work_dir / f"ext_batch_{config.size}_{config.seed}.db"
    base_rep = run_benchmark(
        config,
        packs,
        db_path=batch_db,
        persist=True,
        verify=True,
        include_concurrency=include_concurrency,
    )
    stages = dict(base_rep.stages)

    # Measure isolated normalization + PreparedConversation construction on one full synthetic pass
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()
    norm_samples_ms: list[float] = []
    recon_samples_ms: list[float] = []
    norm_elapsed = 0.0
    recon_elapsed = 0.0
    norm_peak_tm = 0
    recon_peak_tm = 0
    total_items = 0

    try:
        # Prepare stream JSONL file on disk lazily using constant RAM
        stream_jsonl_path = work_dir / f"ext_stream_{config.size}_{config.seed}.jsonl"
        with stream_jsonl_path.open("wb") as s_fh:
            for batch_idx, raw_bytes, _ in iter_workload_jsonl_batches(config):
                s_fh.write(raw_bytes)
                val_raw = validate_and_ingest_bytes(
                    raw_bytes,
                    source_name=f"norm_{batch_idx}.jsonl",
                    normalizer=None,
                    limits=IngestionLimits(
                        max_upload_bytes=max(10 * 1024 * 1024, config.batch_size * 32 * 1024),
                        max_records_per_batch=max(10_000, config.batch_size),
                    ),
                )
                # Isolated Normalization stage
                tracemalloc.reset_peak()
                t0 = perf_counter()
                for rec in val_raw.accepted:
                    tn0 = perf_counter()
                    nc = normalize_conversation(rec.conversation)
                    PreparedConversation.from_conversation(nc)
                    norm_samples_ms.append((perf_counter() - tn0) * 1000.0)
                    total_items += 1
                norm_elapsed += perf_counter() - t0
                _, pk_n = tracemalloc.get_traced_memory()
                norm_peak_tm = max(norm_peak_tm, pk_n)

                # Isolated Stream Reader + Reconstructor stage (bounded frames)
                tracemalloc.reset_peak()
                t0 = perf_counter()
                import io

                reconstructor = ConversationReconstructor(
                    stream_id=f"bench_recon_{batch_idx}",
                    source_name="bench_recon.jsonl",
                    limits=StreamResourceLimits(batch_size=config.batch_size),
                )
                with io.BytesIO(raw_bytes) as bio:
                    reader = IncrementalJsonlReader(bio, max_record_bytes=256 * 1024)
                    for frame in reader.iter_frames():
                        tr0 = perf_counter()
                        reconstructor.apply_frame(frame, batch_id=f"sb_{batch_idx}")
                        recon_samples_ms.append((perf_counter() - tr0) * 1000.0)
                recon_elapsed += perf_counter() - t0
                _, pk_r = tracemalloc.get_traced_memory()
                recon_peak_tm = max(recon_peak_tm, pk_r)

        def _tps(n: int, dt: float) -> float:
            return round(n / dt, 2) if dt > 0 and n > 0 else 0.0

        def _avg(n: int, dt: float) -> float:
            return round((dt * 1000.0) / n, 4) if n > 0 else 0.0

        rss_cur, rss_pk, rss_meth = _read_process_rss_bytes()
        stages["normalization"] = StageMetrics(
            stage_name="normalization",
            conversations_processed=total_items,
            batches_processed=base_rep.stages["ingestion"].batches_processed,
            elapsed_seconds=round(norm_elapsed, 6),
            throughput_conv_per_sec=_tps(total_items, norm_elapsed),
            avg_ms_per_conversation=_avg(total_items, norm_elapsed),
            latency=_build_latency_stats(
                norm_samples_ms, granularity="per_conversation", include_percentiles=True
            ),
            memory=MemoryStats(
                tracemalloc_peak_bytes=norm_peak_tm,
                process_rss_bytes=rss_cur,
                process_peak_rss_bytes=rss_pk,
                measurement_method=rss_meth,
            ),
        )
        stages["reconstruction"] = StageMetrics(
            stage_name="reconstruction",
            conversations_processed=len(recon_samples_ms),
            batches_processed=base_rep.stages["ingestion"].batches_processed,
            elapsed_seconds=round(recon_elapsed, 6),
            throughput_conv_per_sec=_tps(len(recon_samples_ms), recon_elapsed),
            avg_ms_per_conversation=_avg(len(recon_samples_ms), recon_elapsed),
            latency=_build_latency_stats(
                recon_samples_ms, granularity="per_record", include_percentiles=True
            ),
            memory=MemoryStats(
                tracemalloc_peak_bytes=recon_peak_tm,
                process_rss_bytes=rss_cur,
                process_peak_rss_bytes=rss_pk,
                measurement_method=rss_meth,
            ),
        )

        # Streaming end-to-end stage
        if include_streaming:
            stream_db = work_dir / f"ext_stream_{config.size}_{config.seed}.db"
            for suffix in ("", "-wal", "-shm"):
                p = Path(f"{stream_db}{suffix}")
                if p.exists():
                    p.unlink()
            tracemalloc.reset_peak()
            t0 = perf_counter()
            s_rep = stream_jsonl_file(
                stream_jsonl_path,
                packs,
                db_path=stream_db,
                limits=StreamResourceLimits(batch_size=config.batch_size),
                verify=True,
            )
            s_dt = perf_counter() - t0
            s_cur, s_pk = tracemalloc.get_traced_memory()
            rss_cur, rss_pk, rss_meth = _read_process_rss_bytes()
            stages["streaming_end_to_end"] = StageMetrics(
                stage_name="streaming_end_to_end",
                conversations_processed=s_rep.stats.conversations_completed,
                batches_processed=s_rep.batches_committed,
                elapsed_seconds=round(s_dt, 6),
                throughput_conv_per_sec=_tps(s_rep.stats.conversations_completed, s_dt),
                avg_ms_per_conversation=_avg(s_rep.stats.conversations_completed, s_dt),
                latency=_build_latency_stats(
                    [s_dt * 1000.0], granularity="full_stream_run", include_percentiles=False
                ),
                memory=MemoryStats(
                    tracemalloc_current_bytes=s_cur,
                    tracemalloc_peak_bytes=s_pk,
                    process_rss_bytes=rss_cur,
                    process_peak_rss_bytes=rss_pk,
                    measurement_method=rss_meth,
                ),
                findings_count=s_rep.stats.total_findings,
                evaluation_errors_count=s_rep.stats.total_evaluation_errors,
                db_size_bytes=_measure_sqlite_footprint_bytes(stream_db),
                integrity_verified=s_rep.verification.valid if s_rep.verification else None,
            )
            for suffix in ("", "-wal", "-shm"):
                p = Path(f"{stream_db}{suffix}")
                if p.exists():
                    p.unlink()

        recovery_res: RecoveryBenchmarkResult | None = None
        if include_recovery:
            rec_db = work_dir / f"ext_recovery_{config.size}_{config.seed}.db"
            for suffix in ("", "-wal", "-shm"):
                p = Path(f"{rec_db}{suffix}")
                if p.exists():
                    p.unlink()
            cut = max(1, config.size // 2)
            t0 = perf_counter()
            r_int = stream_jsonl_file(
                stream_jsonl_path,
                packs,
                db_path=rec_db,
                stream_id=f"rec_bench_{config.size}",
                limits=StreamResourceLimits(
                    batch_size=min(config.batch_size, max(1, cut // 2)),
                    max_records_per_run=cut,
                ),
            )
            dt_int = perf_counter() - t0
            t0 = perf_counter()
            r_res = stream_jsonl_file(
                stream_jsonl_path,
                packs,
                db_path=rec_db,
                stream_id=f"rec_bench_{config.size}",
                limits=StreamResourceLimits(batch_size=config.batch_size),
                resume=True,
                verify=True,
            )
            dt_res = perf_counter() - t0
            repo_rec = AuditRepository(rec_db)
            total_persisted = sum(r.total_conversations for r in repo_rec.list_audit_runs(limit=10_000))
            rec_db_bytes = _measure_sqlite_footprint_bytes(rec_db) or 0
            recovery_res = RecoveryBenchmarkResult(
                total_records=config.size,
                interrupted_after_records=r_int.committed_line_number,
                backlog_records=max(0, config.size - r_int.committed_line_number),
                interrupt_elapsed_seconds=round(dt_int, 6),
                recovery_elapsed_seconds=round(dt_res, 6),
                recovered_calls=r_res.stats.conversations_completed - r_int.stats.conversations_completed,
                duplicate_audits=max(0, total_persisted - config.size),
                final_chain_valid=bool(r_res.verification and r_res.verification.valid),
                db_size_bytes=rec_db_bytes,
            )
            for suffix in ("", "-wal", "-shm"):
                p = Path(f"{rec_db}{suffix}")
                if p.exists():
                    p.unlink()

        if stream_jsonl_path.exists():
            stream_jsonl_path.unlink()
    finally:
        if not was_tracing:
            tracemalloc.stop()

    e2e_tps = float(base_rep.summary.get("e2e_throughput_conv_per_sec", 0.0))
    daily_avg_rps = round(100_000 / 86_400.0, 4)
    burst_5x_rps = round(daily_avg_rps * 5.0, 4)
    burst_10x_rps = round(daily_avg_rps * 10.0, 4)
    headroom_vs_avg = round(e2e_tps / daily_avg_rps, 2) if daily_avg_rps > 0 else 0.0

    capacity = {
        "target_daily_calls": 100_000,
        "daily_avg_arrival_rate_cps": daily_avg_rps,
        "burst_5x_cps": burst_5x_rps,
        "burst_10x_cps": burst_10x_rps,
        "measured_batch_e2e_tps": e2e_tps,
        "measured_stream_e2e_tps": (
            stages["streaming_end_to_end"].throughput_conv_per_sec
            if "streaming_end_to_end" in stages
            else None
        ),
        "headroom_vs_daily_avg_x": headroom_vs_avg,
        "headroom_vs_10x_burst_x": round(e2e_tps / burst_10x_rps, 2) if burst_10x_rps > 0 else 0.0,
        "single_node_sqlite_constraint": (
            "Single-process/single-host SQLite WAL writer lock serializes commits (~1 writer at a time); "
            "10x sustained daily volume (1,000,000 calls/day) or multi-host horizontal scaling requires PostgreSQL."
        ),
    }

    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{batch_db}{suffix}")
        if p.exists():
            p.unlink()

    return ExtendedBenchmarkReport(
        environment=base_rep.environment,
        workload_config=config,
        policy_packs_used=base_rep.policy_packs_used,
        stages=stages,
        recovery=recovery_res,
        concurrency=base_rep.concurrency,
        capacity_analysis=capacity,
        summary=base_rep.summary,
    )
