#!/bin/bash
cd /home/claude/awg-router
timeout 170 python3 -m unittest tests.test_v127_s31f.{OldKernelTest,HostNftTest,BackTest,ProgramTest,PortsTest,PairsTest,ConfTest,KeeperTest,AliveTest,CutTest,FirewallTest,KernelProbeTest,RulesTextTest,AccountTextTest,RoutesTest} > /tmp/u31f.out 2>&1 </dev/null; grep -E '^(FAIL|ERROR|Ran|OK|FAILED|[A-Za-z]*Error)' /tmp/u31f.out
