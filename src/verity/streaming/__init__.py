"""Continuous ingestion, stream conversation reconstruction, and checkpointed execution."""

from verity.streaming.models import (
    ConversationAssemblyState,
    IncompleteConversationPolicy,
    StreamBackpressureError,
    StreamCheckpoint,
    StreamCheckpointError,
    StreamConcurrencyError,
    StreamError,
    StreamErrorCategory,
    StreamEventEnvelope,
    StreamProcessingReport,
    StreamProcessingStats,
    StreamRecordIssue,
    StreamRecordKind,
    StreamResourceLimits,
)
from verity.streaming.processor import StreamIngestionPipeline, stream_jsonl_file
from verity.streaming.reader import (
    IncrementalJsonlReader,
    StreamLineFrame,
    compute_prefix_sha256_bounded,
)
from verity.streaming.reconstructor import ConversationReconstructor, FrameApplyOutcome
from verity.streaming.worker import ContinuousAuditWorker, WorkerStepResult

__all__ = [
    "ContinuousAuditWorker",
    "ConversationAssemblyState",
    "WorkerStepResult",
    "ConversationReconstructor",
    "FrameApplyOutcome",
    "IncompleteConversationPolicy",
    "IncrementalJsonlReader",
    "StreamBackpressureError",
    "StreamCheckpoint",
    "StreamCheckpointError",
    "StreamConcurrencyError",
    "StreamError",
    "StreamErrorCategory",
    "StreamEventEnvelope",
    "StreamIngestionPipeline",
    "StreamLineFrame",
    "StreamProcessingReport",
    "StreamProcessingStats",
    "StreamRecordIssue",
    "StreamRecordKind",
    "StreamResourceLimits",
    "compute_prefix_sha256_bounded",
    "stream_jsonl_file",
]
