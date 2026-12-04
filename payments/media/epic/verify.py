"""Run the deterministic EPIC reference corpus without a network or wallet."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def run(*command):
    print(f"Running {' '.join(command)}", flush=True)
    subprocess.run(command, cwd=HERE, check=True)


if __name__ == "__main__":
    run("node", "--test", "core.test.mjs")
    run(sys.executable, "test_profiles.py")
    run(sys.executable, "auction/test_auction.py")
    run(sys.executable, "crowdfunding/test_crowdfund.py")
    run(sys.executable, "fixed-invoice/test_invoice.py")
    run("node", "fixed-invoice/verify.mjs")
