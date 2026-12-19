#!/bin/bash
cd ${D:-/home/claude/awg-router}; find . -name __pycache__ -prune -exec rm -rf {} +
timeout -k 2 ${T:-170} python3 -m unittest ${@:-tests.test_v127_s31f} > /tmp/road.out 2>&1 < /dev/null; echo "rc $?" >> /tmp/road.out
grep -E '^(FAIL|ERROR|OK|Ran|rc|[A-Za-z.]*Error)' /tmp/road.out
