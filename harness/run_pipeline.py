# Runs the full Phishiphy ML pipeline end to end from the harness directory

import subprocess
import sys

STEPS = [
    "src/split.py",
    "src/baseline.py",
    "src/model-trainer.py",
    "src/model-converter.py",
    "src/calibrate.py",
    "src/build-threat-bloom.py",
    "src/results.py",
]


def main():
    for step in STEPS:
        print(f"\n=== Running {step} ===")
        subprocess.run([sys.executable, step], check=True)
    print("\n=== Full pipeline finished ===")


if __name__ == "__main__":
    main()
