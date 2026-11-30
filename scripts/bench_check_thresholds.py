#!/usr/bin/env python3
"""Capture and compare Criterion latency estimates from comparable benchmark runs."""

from __future__ import annotations

import argparse
import json
import math
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

CRITERION_DIR = Path(__file__).resolve().parents[1] / "target" / "criterion"
DEFAULT_TOLERANCE = 0.15
TOLERANCES = {
    "habss_drain_overhead/": 0.05,
    "h3_send_response/": 0.20,
    "pmu_snapshot/syscall/": 0.20,
    "pmu_snapshot/snapshot_hot/": 0.20,
    "pmu_primitives/": 0.10,
    "pool_adaptive_tick/": 0.20,
    "pool_adaptive_idle/": 0.20,
}


@dataclass(frozen=True)
class Estimate:
    point_ns: float
    lower_ns: float
    upper_ns: float

    def __post_init__(self) -> None:
        values = (self.lower_ns, self.point_ns, self.upper_ns)
        if not all(
            type(value) in (int, float) and math.isfinite(value) and value >= 0
            for value in values
        ):
            raise ValueError("estimates must be finite and non-negative")
        if self.lower_ns > self.upper_ns:
            raise ValueError("the confidence interval bounds are reversed")


def criterion_estimates(directory: Path) -> dict[str, Estimate]:
    estimates = {}
    for path in sorted(directory.glob("**/new/estimates.json")):
        try:
            # Criterion sanitizes group slashes on disk. Keep its actual ID for tolerances.
            metadata = path.with_name("benchmark.json")
            if metadata.is_file():
                name = json.loads(metadata.read_text(encoding="utf-8"))["full_id"]
            else:
                name = path.parent.parent.relative_to(directory).as_posix()
            if not isinstance(name, str) or not name or name in estimates:
                raise ValueError("invalid or duplicate benchmark ID")
            mean = json.loads(path.read_text(encoding="utf-8"))["mean"]
            interval = mean["confidence_interval"]
            estimates[name] = Estimate(
                mean["point_estimate"], interval["lower_bound"], interval["upper_bound"]
            )
        except (KeyError, OverflowError, TypeError, ValueError) as error:
            raise ValueError(f"{path}: invalid Criterion estimates ({error})") from error
    if not estimates:
        raise ValueError(f"No Criterion estimates in {directory}. Run the benchmarks first.")
    return estimates


def capture(path: Path, current: dict[str, Estimate]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {name: asdict(estimate) for name, estimate in current.items()}
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        temporary = Path(directory) / "baseline.json"
        temporary.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary.replace(path)
    print(f"Captured {len(current)} estimates in {path}.")


def compare(path: Path, current: dict[str, Estimate]) -> int:
    if not path.is_file():
        raise ValueError(f"No baseline at {path}. Capture one before comparing.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data:
            raise ValueError("baseline must contain at least one estimate")
        baseline = {name: Estimate(**estimate) for name, estimate in data.items()}
    except (OverflowError, TypeError, ValueError) as error:
        raise ValueError(f"{path}: invalid baseline ({error})") from error

    missing = baseline.keys() - current.keys()
    regressions = 0
    for name in sorted(baseline.keys() & current.keys()):
        reference, measured = baseline[name], current[name]
        tolerance = next(
            (limit for prefix, limit in TOLERANCES.items() if name.startswith(prefix)),
            DEFAULT_TOLERANCE,
        )
        if measured.lower_ns > reference.upper_ns * (1 + tolerance):
            status = "FAIL"
            regressions += 1
        elif (
            measured.point_ns > reference.point_ns
            and measured.lower_ns <= reference.upper_ns
            and reference.lower_ns <= measured.upper_ns
        ):
            status = "WARN (confidence intervals overlap)"
        else:
            status = "PASS"
        print(
            f"{status}: {name}  {reference.point_ns:.3g} ns -> {measured.point_ns:.3g} ns"
            f"  (tolerance {tolerance:.0%})"
        )

    for name in sorted(missing):
        print(f"MISSING: {name} has no current estimate.", file=sys.stderr)
    extra = current.keys() - baseline.keys()
    if extra:
        print(f"Skipped {len(extra)} current estimates without a baseline.", file=sys.stderr)
    return 2 if missing else int(regressions > 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "compare"))
    parser.add_argument("baseline", type=Path, help="path to the baseline JSON file")
    parser.add_argument(
        "--criterion-dir", type=Path, default=CRITERION_DIR,
        help="Criterion output directory (default: target/criterion)",
    )
    args = parser.parse_args()
    try:
        current = criterion_estimates(args.criterion_dir)
        if args.action == "compare":
            return compare(args.baseline, current)
        capture(args.baseline, current)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
