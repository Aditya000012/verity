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
    LatencyStats,
    MemoryStats,
    StageMetrics,
    WorkloadConfig,
)
from verity.detection.evaluator import audit_batch
from verity.ingestion.models import IngestionLimits
from verity.ingestion.validator import validate_and_ingest_bytes
from verity.normalization.normalizer import normalize_conversation
from verity.policies.models import PolicyPack
from verity.storage.models import StorageError
from verity.storage.repository import AuditRepository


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
