#!/usr/bin/env python3
"""Monitor the Avalon miner while overclocked.

Logs a CSV line every --interval seconds and warns when something looks wrong.
Does not change miner settings (read-only API calls).

Usage:
    python3 monitor.py --minutes 60 --interval 30
    python3 monitor.py --minutes 60 --interval 30 --csv logs/oc-608.csv
"""
import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from miner import api, status  # noqa: E402

WARN_TMAX = 88.0        # °C, absolute warning (target temp is 90)
WARN_POWER = 135.0      # W, above the 125 W MPO cap
WARN_HW_DELTA = 10      # new hardware errors within the window


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def get_ps_power(ps: str):
    """PS[0 0 0 4 2763 126 342] -> 126 (watts)."""
    try:
        return float(ps.split()[5])
    except Exception:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=60)
    ap.add_argument("--interval", type=float, default=30)
    ap.add_argument("--csv", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                 "data", "oc_monitor.csv"))
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.csv), exist_ok=True)
    csv_new = not os.path.exists(args.csv)
    fh = open(args.csv, "a", buffering=1, encoding="utf-8")
    if csv_new:
        fh.write("ts,worklevel,sf0,tmax,tavg,tart,power_w,pvt_v0,hw_errors,accepted,mhs_av,mhs_5s\n")

    started = time.time()
    last = None
    hw_start = None
    while time.time() - started < args.minutes * 60:
        try:
            st = status()
            d = api("devs")["DEVS"][0]
            hw = int(d.get("Hardware Errors", 0))
            if hw_start is None:
                hw_start = hw
            power = get_ps_power(st.get("ps", ""))
            line = ",".join(str(x) for x in [
                now(), st.get("worklevel"), st.get("sf0"), st.get("tmax"), st.get("tavg"),
                st.get("tart"), power, st.get("pvt_v0"), hw, d.get("Accepted"),
                d.get("MHS av"), d.get("MHS 5s"),
            ])
            fh.write(line + "\n")
            print(f"{now()} | SF0={st.get('sf0')} | TMax={st.get('tmax')} TAvg={st.get('tavg')} "
                  f"| {power} W | HW={hw} | MHS 5s={d.get('MHS 5s'):.0f}", flush=True)

            alerts = []
            try:
                if float(st.get("tmax")) >= WARN_TMAX:
                    alerts.append(f"TMax={st.get('tmax')}C >= {WARN_TMAX}")
            except (TypeError, ValueError):
                pass
            if power is not None and power > WARN_POWER:
                alerts.append(f"power {power}W > {WARN_POWER}W")
            if last is not None and hw - last > WARN_HW_DELTA:
                alerts.append(f"hardware errors +{hw - last}")
            for a in alerts:
                print(f"  !! WARNING: {a}", flush=True)
            last = hw
        except Exception as exc:
            print(f"{now()} | read error: {exc}", flush=True)
        time.sleep(args.interval)

    total_hw = (last or hw_start or 0) - (hw_start or 0)
    print(f"--- monitor finished: {args.minutes} min, new HW errors: {total_hw}, csv: {args.csv}",
          flush=True)
    fh.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
