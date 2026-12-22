#!/usr/bin/env python3
"""Summarize downloaded shard scan artifacts into a CSV report."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

TOOLS = ("Semgrep CE", "Semgrep AppSec", "Snyk Code", "CodeQL")


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize scan artifacts to CSV.")
    parser.add_argument("scans_dir")
    parser.add_argument("output_csv")
    args = parser.parse_args()

    scans_root = Path(args.scans_dir)
    out_csv = Path(args.output_csv)
    out_csv.parent.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, object]] = []

    for scan_dir in sorted(scans_root.glob("scan-*")):
        if not scan_dir.is_dir():
            continue

        snap_path = scan_dir / "snapshot.json"
        status_path = scan_dir / "scanner-status.json"

        snap = {}
        if snap_path.is_file():
            try:
                snap = json.loads(snap_path.read_text(encoding="utf-8"))
            except Exception:
                snap = {}

        snapshot_id = str(snap.get("snapshot_id") or scan_dir.name.removeprefix("scan-"))
        repo = str(snap.get("repo") or "")
        sha = str(snap.get("sha") or "")
        state = str(snap.get("state") or "")
        record_id = str(snap.get("record_id") or "")

        manifest = {}
        if status_path.is_file():
            try:
                manifest = json.loads(status_path.read_text(encoding="utf-8"))
            except Exception:
                manifest = {}

        tools_map = manifest.get("tools") if isinstance(manifest.get("tools"), dict) else {}
        checkout_sha = str(manifest.get("target_checkout_sha") or "")

        for tool in TOOLS:
            entry = tools_map.get(tool) if isinstance(tools_map.get(tool), dict) else {}
            sarif_info = entry.get("sarif") if isinstance(entry.get("sarif"), dict) else {}
            rows.append(
                {
                    "snapshot_id": snapshot_id,
                    "record_id": record_id,
                    "state": state,
                    "repo": repo,
                    "requested_sha": sha,
                    "checked_out_sha": checkout_sha,
                    "tool": tool,
                    "outcome": entry.get("outcome", "missing"),
                    "exit_code": entry.get("exit_code", ""),
                    "sarif_state": sarif_info.get("state", "missing"),
                    "result_count": sarif_info.get("result_count", 0),
                    "complete": entry.get("complete", False),
                    "tool_version": entry.get("version", ""),
                }
            )

    fieldnames = [
        "snapshot_id",
        "record_id",
        "state",
        "repo",
        "requested_sha",
        "checked_out_sha",
        "tool",
        "outcome",
        "exit_code",
        "sarif_state",
        "result_count",
        "complete",
        "tool_version",
    ]

    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {len(rows)} tool rows to {out_csv}")


if __name__ == "__main__":
    main()
