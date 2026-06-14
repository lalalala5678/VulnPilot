#!/usr/bin/env python3
from __future__ import annotations

import sys


MESSAGE = (
    "task_watchdog.py has been retired. "
    "Use the merged main-session watchdog cron task instead: "
    "vuln-pipeline-watchdog-main."
)


def main() -> int:
    sys.stderr.write(MESSAGE + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
