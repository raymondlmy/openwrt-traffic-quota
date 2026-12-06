#!/usr/bin/env python3
"""Unresolved IPv6 privacy addresses fold into one report line; IPv4 stays listed."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
fails = 0


def check(name: str, condition: bool) -> None:
    global fails
    print(("PASS  " if condition else "FAIL  ") + name)
    fails += 0 if condition else 1


spec = importlib.util.spec_from_file_location("report", REPO / "src/r3s-accounting-report.py")
rep = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(rep)


def row(ip, rx, tx):
    return {"ip": ip, "rx": rx, "tx": tx, "total": rx + tx}


MB = 1024 * 1024
data = [row("2001:db8::1", 3 * MB, MB), row("2001:db8::2", MB, 0), row("203.0.113.9", 10, 5)]

check("label mixes v4 and v6", rep.unresolved_label(data) == "1 IPv4 client, 2 IPv6 addresses")
check("label empty", rep.unresolved_label([]) == "0 clients")
check("label v6 only", rep.unresolved_label(data[:2]) == "2 IPv6 addresses")
alerts = rep.unresolved_alerts(data)
check("small v6 does not alert, v4 does", alerts == [("203.0.113.9", 15)])
big = data + [row("2001:db8::3", 200 * MB, 0)]
alerts = rep.unresolved_alerts(big)
check("large v6 folds into one alert", len(alerts) == 2 and alerts[1][0] == "3 IPv6 addresses")
v4, v6 = rep.split_unresolved(big)
check("split keeps v4 separate", len(v4) == 1 and len(v6) == 3)
check("sum_rows", rep.sum_rows(v6)[2] == 205 * MB)

sys.exit(1 if fails else 0)
