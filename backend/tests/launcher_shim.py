"""Test helper: a launcher that behaves like the Windows venv redirector.

    python launcher_shim.py <arguments for python>

It starts ``python <arguments>`` as a child process, waits for it and exits with its
exit code, so the process its caller holds is never the one doing the work. It
forwards nothing else (no signals, no stop requests): stopping the server must work
through the server's own PID and stop files.
"""

from __future__ import annotations

import subprocess
import sys

if __name__ == "__main__":
    raise SystemExit(subprocess.call([sys.executable, *sys.argv[1:]]))
