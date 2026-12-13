"""Run a command with this project's .env loaded (keys stay out of shell history).

    python scripts/with_env.py python -m pytest -q
"""
import subprocess
import sys

sys.path.insert(0, ".")
from bench.envfile import load  # noqa: E402

load()
sys.exit(subprocess.call(sys.argv[1:]))
