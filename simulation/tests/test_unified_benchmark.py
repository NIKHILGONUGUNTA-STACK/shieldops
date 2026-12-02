"""Automated tests for Phase 9.0 Unified Load, Evasion & Markov/Welford/Louvain Benchmark Harness."""

from pathlib import Path

from simulation.benchmark import BenchmarkConfig, UnifiedBenchmarkHarness


def test_unified_benchmark_achieves_sla_and_detects_all_vectors(tmp_path: Path):
    cfg = BenchmarkConfig(
        seed=42,
        benign_sessions=60,
        step_skip_attacks=20,
        volumetric_spikes=15,
        bola_syndicate_ips=4,
        bola_syndicate_targets=4,
        max_p95_latency_ms=10.0,
    )
    harness = UnifiedBenchmarkHarness(cfg)
    report = harness.run()

    assert report.benchmark_id == "BENCH-PHASE9-SEED42"
    assert report.detection.false_positives == 0
    assert report.detection.false_positive_rate == 0.0
    assert report.detection.step_skip_detected == 20
    assert report.detection.volumetric_outliers_detected == 15
    assert report.detection.louvain_syndicates_detected >= 1
    assert report.detection.markov_funnels_extracted >= 2
    assert report.detection.overall_attack_recall == 1.0
    assert report.latency.p95_ms <= cfg.max_p95_latency_ms
    assert report.latency.throughput_eps > 100.0
    assert report.sla_passed is True

    out_file = tmp_path / "phase9_report.json"
    UnifiedBenchmarkHarness.export_json(report, out_file)
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "BENCH-PHASE9-SEED42" in content


def test_unified_benchmark_is_deterministic():
    cfg = BenchmarkConfig(seed=99, benign_sessions=30, step_skip_attacks=10, volumetric_spikes=10)
    r1 = UnifiedBenchmarkHarness(cfg).run()
    r2 = UnifiedBenchmarkHarness(cfg).run()

    assert r1.detection == r2.detection
    assert r1.sla_passed == r2.sla_passed


def test_unified_benchmark_cli_runs_and_exports_json(tmp_path: Path):
    from typer.testing import CliRunner
    from simulation.cli import app

    out_file = tmp_path / "cli_bench.json"
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["benchmark", "run", "--seed", "42", "--benign-sessions", "30", "--output", str(out_file)],
    )
    assert result.exit_code == 0, result.output
    assert "BENCH-PHASE9-SEED42" in result.output
    assert out_file.exists()
