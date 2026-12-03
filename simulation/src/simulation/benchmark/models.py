"""Typed domain models for Phase 9.0 Unified Benchmark & Evasion Harness."""

from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class BenchmarkConfig(BaseModel):
    seed: int = Field(default=42, description="Deterministic RNG seed")
    benign_sessions: int = Field(default=100, ge=10)
    step_skip_attacks: int = Field(default=25, ge=1)
    volumetric_spikes: int = Field(default=20, ge=1)
    bola_syndicate_ips: int = Field(default=4, ge=2)
    bola_syndicate_targets: int = Field(default=4, ge=2)
    max_p95_latency_ms: float = Field(default=5.0, gt=0.0)


class StageLatencyStats(BaseModel):
    events_evaluated: int
    total_elapsed_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    throughput_eps: float


class EvasionSuiteResult(BaseModel):
    total_benign_evaluated: int
    false_positives: int
    false_positive_rate: float
    step_skip_detected: int
    step_skip_total: int
    volumetric_outliers_detected: int
    volumetric_outliers_total: int
    louvain_syndicates_detected: int
    markov_funnels_extracted: int
    overall_attack_recall: float


class UnifiedBenchmarkReport(BaseModel):
    benchmark_id: str
    seed: int
    generated_at: str
    latency: StageLatencyStats
    detection: EvasionSuiteResult
    sla_passed: bool
    notes: Optional[List[str]] = None
