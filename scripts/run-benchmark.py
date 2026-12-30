import argparse
from terrascan.benchmark import run_benchmark

parser = argparse.ArgumentParser(description="Evaluate a labelled TERRASCAN research dataset")
parser.add_argument("csv", help="CSV with required labelled feature columns")
parser.add_argument("--output", default="artifacts/benchmark")
args = parser.parse_args()
print(run_benchmark(args.csv, args.output))
