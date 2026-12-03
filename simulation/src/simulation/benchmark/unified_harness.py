"""Unified End-to-End Benchmark Harness combining Markov, Welford, and Louvain engines."""

import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from simulation.benchmark.models import (
    BenchmarkConfig,
    EvasionSuiteResult,
    StageLatencyStats,
    UnifiedBenchmarkReport,
)
from simulation.graph.threat_graph_engine import ThreatGraphEngine
from simulation.ml.markov_sequencer import MarkovSequencer
from simulation.ml.models import SequenceStep, SessionTrace
from simulation.ml.welford_outlier import StreamingOutlierDetector


class UnifiedBenchmarkHarness:
    """Executes deterministic load, evasion, and correlation benchmarks across Phase 7.9 and 8.4 engines."""

    def __init__(self, config: Optional[BenchmarkConfig] = None):
        self.config = config or BenchmarkConfig()

    def run(self) -> UnifiedBenchmarkReport:
        rng = random.Random(self.config.seed)

        # 1. Generate benign training & evaluation sessions
        train_sessions = self._generate_benign_sessions(rng, self.config.benign_sessions, prefix="train")
        eval_benign_sessions = self._generate_benign_sessions(rng, self.config.benign_sessions, prefix="eval")

        # 2. Train Markov Sequencer & Welford Streaming Outlier Detector
        markov = MarkovSequencer()
        profile = markov.train(
            train_sessions,
            name="phase9_benchmark_profile",
            anomaly_threshold=3.5,
            min_funnel_probability=0.50,
        )

        welford = StreamingOutlierDetector(z_threshold=3.5)
        for sess in train_sessions:
            for step in sess.steps:
                base_bytes = 640 if "accounts" in step.path else 420
                welford.update(
                    step.method,
                    step.path,
                    payload_bytes=base_bytes + rng.randint(-40, 40),
                    latency_ms=12.0 + rng.uniform(-2.0, 2.0),
                )

        graph = ThreatGraphEngine()
        latencies_ms: List[float] = []

        # 3. Evaluate Benign Sessions (verify zero/low FP)
        false_positives = 0
        for idx, sess in enumerate(eval_benign_sessions):
            t0 = time.perf_counter()
            seq_rep = markov.evaluate_session(sess)
            is_vol_outlier = False
            for step in sess.steps:
                base_bytes = 640 if "accounts" in step.path else 420
                out_res = welford.evaluate(
                    step.method,
                    step.path,
                    payload_bytes=base_bytes + rng.randint(-20, 20),
                    latency_ms=12.0 + rng.uniform(-1.0, 1.0),
                )
                if out_res.is_outlier:
                    is_vol_outlier = True
                graph.ingest_telemetry_event(
                    source_ip=f"10.10.{idx % 50}.{(idx % 200) + 1}",
                    subject=sess.session_id,
                    customer_id=f"cust-{idx}",
                    route=step.path,
                    http_method=step.method,
                    status_code=200,
                )
            elapsed = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed)
            if seq_rep.is_anomalous or is_vol_outlier:
                false_positives += 1

        # 4. Evaluate Step-Skipping Attacks (POST /api/v1/transfers without prior lookup)
        step_skip_detected = 0
        for i in range(self.config.step_skip_attacks):
            attack_sess = SessionTrace(
                session_id=f"step-skip-{i}",
                steps=[
                    SequenceStep(method="POST", path="/api/v1/transfers"),
                    SequenceStep(method="POST", path="/api/v1/transfers"),
                ],
            )
            t0 = time.perf_counter()
            rep = markov.evaluate_session(attack_sess)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if rep.is_anomalous:
                step_skip_detected += 1

        # 5. Evaluate Volumetric Exfiltration Spikes (+3.5 sigma)
        vol_detected = 0
        for i in range(self.config.volumetric_spikes):
            t0 = time.perf_counter()
            res = welford.evaluate(
                "GET",
                "/api/v1/accounts",
                payload_bytes=125000 + rng.randint(0, 25000),
                latency_ms=14.0,
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if res.is_outlier:
                vol_detected += 1

        # 6. Evaluate Coordinated BOLA Syndicate Ring via Louvain
        for ip_idx in range(self.config.bola_syndicate_ips):
            src_ip = f"198.51.100.{10 + ip_idx}"
            for tgt_idx in range(self.config.bola_syndicate_targets):
                t0 = time.perf_counter()
                graph.ingest_telemetry_event(
                    source_ip=src_ip,
                    subject=f"mule-user-{ip_idx}",
                    customer_id=f"victim-cust-{tgt_idx}",
                    route=f"/api/v1/customers/victim-cust-{tgt_idx}",
                    http_method="GET",
                    status_code=200,
                    anomaly_flags="BOLA_CONFIRMED_LEAK",
                )
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        syndicates = graph.detect_syndicates(resolution=1.0, min_cluster_size=2)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        # Compute Latency & Recall Metrics
        sorted_lat = sorted(latencies_ms)
        total_ms = sum(sorted_lat)
        n = len(sorted_lat)
        p50 = sorted_lat[int(0.50 * (n - 1))] if n else 0.0
        p95 = sorted_lat[int(0.95 * (n - 1))] if n else 0.0
        p99 = sorted_lat[int(0.99 * (n - 1))] if n else 0.0
        throughput_eps = (n / (total_ms / 1000.0)) if total_ms > 0 else 0.0

        total_attacks = self.config.step_skip_attacks + self.config.volumetric_spikes
        total_detected = step_skip_detected + vol_detected
        recall = (total_detected / total_attacks) if total_attacks > 0 else 1.0
        fpr = false_positives / len(eval_benign_sessions)

        sla_passed = (
            p95 <= self.config.max_p95_latency_ms
            and recall >= 0.95
            and fpr <= 0.05
            and len(syndicates) >= 1
        )

        return UnifiedBenchmarkReport(
            benchmark_id=f"BENCH-PHASE9-SEED{self.config.seed}",
            seed=self.config.seed,
            generated_at=datetime.now(timezone.utc).isoformat(),
            latency=StageLatencyStats(
                events_evaluated=n,
                total_elapsed_ms=round(total_ms, 3),
                p50_ms=round(p50, 4),
                p95_ms=round(p95, 4),
                p99_ms=round(p99, 4),
                throughput_eps=round(throughput_eps, 1),
            ),
            detection=EvasionSuiteResult(
                total_benign_evaluated=len(eval_benign_sessions),
                false_positives=false_positives,
                false_positive_rate=round(fpr, 4),
                step_skip_detected=step_skip_detected,
                step_skip_total=self.config.step_skip_attacks,
                volumetric_outliers_detected=vol_detected,
                volumetric_outliers_total=self.config.volumetric_spikes,
                louvain_syndicates_detected=len(syndicates),
                markov_funnels_extracted=len(profile.critical_funnels),
                overall_attack_recall=round(recall, 4),
            ),
            sla_passed=sla_passed,
            notes=[
                "Evaluated MarkovSequencer, StreamingOutlierDetector (Welford), and ThreatGraphEngine (Louvain)."
            ],
        )

    @staticmethod
    def export_json(report: UnifiedBenchmarkReport, output_path: Path) -> None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report.model_dump(), indent=2), encoding="utf-8")

    def _generate_benign_sessions(self, rng: random.Random, count: int, prefix: str) -> List[SessionTrace]:
        sessions: List[SessionTrace] = []
        for i in range(count):
            cid = f"cust-{1000 + i}"
            aid = f"acc-{2000 + i}"
            steps = [
                SequenceStep(method="GET", path=f"/api/v1/customers/{cid}"),
                SequenceStep(method="GET", path="/api/v1/accounts"),
                SequenceStep(method="GET", path=f"/api/v1/accounts/{aid}/balance"),
            ]
            if rng.random() < 0.7:
                steps.append(SequenceStep(method="POST", path="/api/v1/transfers"))
            sessions.append(SessionTrace(session_id=f"{prefix}-sess-{i}", steps=steps))
        return sessions
