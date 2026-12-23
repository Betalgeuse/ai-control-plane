#!/usr/bin/env python3
"""Build the committed replay inputs from local data.

    python3 tools/replay_export.py --hourly usage.json --out docs/forecast/replay \\
        [--merged-repo OWNER/NAME ...] [--from 2026-10-29] [--to 2026-12-23]

--hourly is a JSON object {"YYYY-MM-DDTHH": tokens} in UTC. The output holds only aggregates:

* usage_hourly.json: tokens per hour, each value rounded to the nearest 1,000.
* merged_prs.json: merged pull requests per UTC day, counted through `gh api` for every --merged-repo.
  Repository names are read from the command line only. They are never written to a file.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import os
import subprocess
import sys

ROUND_TO = 1000


def round_hourly(raw: dict[str, float], start: dt.date, end: dt.date) -> dict[str, int]:
    """Values rounded to the nearest ROUND_TO, keys kept when the hour is inside [start, end] (UTC days)."""
    out = {}
    for key in sorted(raw):
        day = dt.datetime.strptime(key, "%Y-%m-%dT%H").date()
        if start <= day <= end:
            out[key] = int(round(raw[key] / ROUND_TO)) * ROUND_TO
    return out


def count_by_day(merged_at: list[str], start: dt.date, end: dt.date) -> dict[str, int]:
    """Counts RFC 3339 merge timestamps per UTC day inside [start, end], zero days left out."""
    days = collections.Counter()
    for stamp in merged_at:
        day = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(dt.timezone.utc).date()
        if start <= day <= end:
            days[day.isoformat()] += 1
    return dict(sorted(days.items()))


def fetch_merged_at(repo: str) -> list[str]:
    cmd = ["gh", "api", "--paginate", "repos/%s/pulls?state=closed&per_page=100" % repo,
           "--jq", ".[] | select(.merged_at != null) | .merged_at"]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise SystemExit("gh api failed for a --merged-repo argument (status %d)" % res.returncode)
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--hourly", required=True, help="local hourly usage JSON")
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--merged-repo", action="append", default=[], metavar="OWNER/NAME",
                    help="repository whose merged pull requests are counted (repeatable)")
    ap.add_argument("--from", dest="start", type=dt.date.fromisoformat, required=True)
    ap.add_argument("--to", dest="end", type=dt.date.fromisoformat, required=True)
    args = ap.parse_args(argv)
    with open(args.hourly) as f:
        raw = json.load(f)
    os.makedirs(args.out, exist_ok=True)
    hourly = round_hourly(raw, args.start, args.end)
    with open(os.path.join(args.out, "usage_hourly.json"), "w") as f:
        json.dump(hourly, f, indent=0, sort_keys=True)
        f.write("\n")
    print("usage_hourly.json: %d hours" % len(hourly))
    if args.merged_repo:
        stamps = [s for repo in args.merged_repo for s in fetch_merged_at(repo)]
        merged = count_by_day(stamps, args.start, args.end)
        with open(os.path.join(args.out, "merged_prs.json"), "w") as f:
            json.dump(merged, f, indent=0, sort_keys=True)
            f.write("\n")
        print("merged_prs.json: %d merged in %d days" % (sum(merged.values()), len(merged)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
