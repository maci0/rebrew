"""A worker process whose fork server something else started first (run by ``test_ops``).

Usage: ``fork_server_preempted.py FILESTORE WORKSPACE REQUEST_JSON``.  A default
``ProcessPoolExecutor`` starts the process's fork server without the supervisor's
preload; two supervised calls follow, and their answers are printed as one JSON list.
"""

import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from rebrew.ops import WorkerConfig, dispatch


def main() -> None:
    filestore, workspace, request = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    with ProcessPoolExecutor(1) as pool:
        assert pool.submit(int, "1").result() == 1
    config = WorkerConfig(filestore, workspace)
    answers = []
    for _ in range(2):
        status, body = dispatch(config, "rebrew.skeleton", request.encode())
        answers.append([status, json.loads(body)])
    print(json.dumps(answers))


if __name__ == "__main__":
    main()
