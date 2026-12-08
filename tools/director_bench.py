"""Run the six synthetic Director scenarios repeatedly and report sample variance."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=3, choices=range(2, 11))
    args = parser.parse_args()
    if not all(os.getenv(key) for key in ("DIRECTOR_EVAL_URL", "DIRECTOR_EVAL_MODEL")):
        parser.error("configure DIRECTOR_EVAL_URL and DIRECTOR_EVAL_MODEL")
    root = Path(__file__).resolve().parents[1]
    fixtures = root / "internal/office/testdata/director-bench"
    cases = {case["Name"]: [] for filename in ("decisions.json", "early-payment.json")
             for case in json.loads((fixtures / filename).read_text())}
    scores = []
    incomplete = 0
    for sample in range(args.samples):
        run = subprocess.run(["go", "test", "-json", "-count=1", "-timeout=35m",
                              "-run", "^TestDirector(Model|EarlyPayment)Eval$", "./internal/office"],
                             cwd=root, stdout=subprocess.PIPE, text=True)
        scored = set()
        results = {}
        for line in run.stdout.splitlines():
            event = json.loads(line)
            case = event.get("Test", "").partition("/")[2]
            if case not in cases:
                continue
            if event.get("Output", "").rstrip().endswith(": BENCH_SCORED"):
                scored.add(case)
            if case in scored and event["Action"] in ("pass", "fail"):
                results[case] = int(event["Action"] == "pass")
        for case, value in results.items():
            cases[case].append(value)
        if set(results) == set(cases):
            scores.append(statistics.mean(results.values()))
        else:
            incomplete += 1
        print(json.dumps({"sample": sample + 1, "scores": results,
                          "unscored": sorted(cases.keys() - results.keys())}), flush=True)
    def summary(values):
        return {"n": len(values), "mean": statistics.mean(values) if values else None,
                "sample_variance": statistics.variance(values) if len(values) > 1 else None}
    print(json.dumps({"model": os.environ["DIRECTOR_EVAL_MODEL"], "complete_samples": summary(scores),
                      "scenarios": {case: summary(values) for case, values in cases.items()}}, indent=2))
    return 2 if incomplete else int(any(score < 1 for score in scores))


if __name__ == "__main__":
    sys.exit(main())
