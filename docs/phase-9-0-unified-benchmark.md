# Phase 9.0 — Unified Load, Evasion & Markov/Welford/Louvain Benchmark Harness

**Milestone:** Phase 9.0  
**Date:** 2026-12-02  
**Status:** `VERIFIED & PRODUCTION READY`  
**Package:** `simulation/src/simulation/benchmark/`

---

## 1. Objective & Architecture

Phase 9.0 delivers a deterministic, reproducible **Unified Benchmark Harness** (`UnifiedBenchmarkHarness`) exercising the Phase 7.9 (`MarkovSequencer`, `StreamingOutlierDetector`) and Phase 8.4 (`ThreatGraphEngine`) engines together under benign load, step-skipping evasion, volumetric exfiltration spikes, and coordinated multi-IP BOLA syndicates.

## 2. Implemented Components

1. **`BenchmarkConfig`, `EvasionSuiteResult`, `StageLatencyStats`, `UnifiedBenchmarkReport`** (`simulation/src/simulation/benchmark/models.py`): Typed Pydantic v2 benchmark schemas and SLA assertions.
2. **`UnifiedBenchmarkHarness`** (`simulation/src/simulation/benchmark/unified_harness.py`):
   - Trains `MarkovSequencer` ($\ge 0.50$ funnel threshold) and `StreamingOutlierDetector` ($+3.5\sigma$ Welford baseline) on deterministic benign sessions.
   - Benchmarks false-positive rate on held-out benign sessions, recall on step-skipping attacks, recall on Welford volumetric spikes, and Louvain community detection on multi-IP BOLA syndicates.
   - Measures P50/P95 per-session analytical latency and sustained throughput (`events/s`), exporting JSON reports via `export_json()`.
3. **CLI Command (`simulation/src/simulation/cli.py`):**
   - `aegis-sim benchmark run --seed 42 --benign-sessions 60 --step-skip 20 --volumetric 15 --output report.json`

## 3. Verification

- **`simulation/tests/test_unified_benchmark.py`:** **3 / 3 tests passing (100% SUCCESS)** covering full SLA pass (`0.0%` FPR, `100.0%` attack recall), deterministic seed reproducibility, and Typer CLI JSON export.
