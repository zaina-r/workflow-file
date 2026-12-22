#!/usr/bin/env python3
"""Build a deterministic GitHub Actions matrix slice for a given shard."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import openpyxl

SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def normalize_header(val: Any) -> str:
    return str(val or "").strip().lower().replace(" ", "_")


def detect_header_row(ws) -> tuple[int, dict[str, int]]:
    for row_idx in (2, 1):
        if row_idx > ws.max_row:
            continue
        mapping: dict[str, int] = {}
        for col_idx in range(1, ws.max_column + 1):
            key = normalize_header(ws.cell(row_idx, col_idx).value)
            if key and key not in mapping:
                mapping[key] = col_idx
        if "record_id" in mapping or "github_repo" in mapping:
            return row_idx, mapping
    return 1, {}


def find_col(mapping: dict[str, int], candidates: list[str]) -> int | None:
    for c in candidates:
        idx = mapping.get(normalize_header(c))
        if idx is not None:
            return idx
    return None


def choose_target_sheet(wb: openpyxl.Workbook, preferred: str | None) -> Any:
    if preferred and preferred in wb.sheetnames:
        return wb[preferred]
    for name in ("validation_candidates", "record_verification_checklist"):
        if name in wb.sheetnames:
            return wb[name]
    return wb.active


def shard_bucket(snapshot_id: str, total_shards: int) -> int:
    digest = hashlib.sha256(snapshot_id.encode("utf-8")).hexdigest()
    return (int(digest[:16], 16) % total_shards) + 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Build scan matrix JSON for a shard.")
    parser.add_argument("audited_workbook")
    parser.add_argument("--reviewer", default="ALL")
    parser.add_argument("--shard", type=int, required=True)
    parser.add_argument("--shards", type=int, default=5)
    parser.add_argument("--sheet", default=None)
    parser.add_argument("--languages", default="python")
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()

    if not (1 <= args.shard <= args.shards):
        raise SystemExit(f"--shard must be between 1 and {args.shards}")

    wb = openpyxl.load_workbook(Path(args.audited_workbook), data_only=True)
    ws = choose_target_sheet(wb, args.sheet)

    header_row, col_map = detect_header_row(ws)
    data_start = header_row + 1

    id_col = find_col(col_map, ["record_id", "id", "cve_id"])
    repo_col = find_col(col_map, ["github_repo", "repo", "repository"])
    parent_col = find_col(col_map, ["parent_sha", "pre_fix_sha", "vulnerable_sha"])
    fixed_col = find_col(col_map, ["fixed_sha", "post_fix_sha", "patched_sha"])
    reviewer_col = find_col(col_map, ["reviewer", "assigned_to", "owner"])
    ready_col = find_col(col_map, ["audit_ready"])
    test_col = find_col(col_map, ["is_test_file"])

    reviewer_filter = (args.reviewer or "ALL").strip().lower()
    candidates: list[dict[str, str]] = []

    for r in range(data_start, ws.max_row + 1):
        record_id = str(ws.cell(r, id_col).value or "").strip() if id_col else f"row-{r}"
        repo = str(ws.cell(r, repo_col).value or "").strip() if repo_col else ""
        if not record_id or not repo:
            continue

        if test_col:
            is_test = str(ws.cell(r, test_col).value or "").strip().upper()
            if is_test in ("TRUE", "1", "YES"):
                continue

        if reviewer_col and reviewer_filter not in ("", "all"):
            rev_val = str(ws.cell(r, reviewer_col).value or "").strip().lower()
            if rev_val and rev_val != reviewer_filter:
                continue

        if ready_col:
            ready_val = str(ws.cell(r, ready_col).value or "").strip().lower()
            if ready_val == "filtered_out":
                continue

        parent_sha = str(ws.cell(r, parent_col).value or "").strip() if parent_col else ""
        fixed_sha = str(ws.cell(r, fixed_col).value or "").strip() if fixed_col else ""

        for state, sha in (("pre_fix", parent_sha), ("post_fix", fixed_sha)):
            if not sha or not SHA_RE.match(sha):
                continue
            snapshot_id = f"{record_id}_{state}"
            if shard_bucket(snapshot_id, args.shards) != args.shard:
                continue
            candidates.append(
                {
                    "snapshot_id": snapshot_id,
                    "record_id": record_id,
                    "state": state,
                    "repo": repo,
                    "sha": sha,
                    "codeql_languages": args.languages,
                }
            )

    candidates.sort(key=lambda x: x["snapshot_id"])
    if args.limit > 0:
        candidates = candidates[: args.limit]

    print(json.dumps({"include": candidates}))


if __name__ == "__main__":
    main()
