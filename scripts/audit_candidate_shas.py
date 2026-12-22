#!/usr/bin/env python3
"""Audit candidate workbook rows and commit SHAs before matrix generation."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import openpyxl

SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def normalize_header(val: Any) -> str:
    return str(val or "").strip().lower().replace(" ", "_")


def detect_header_row(ws) -> tuple[int, dict[str, int]]:
    """Support either standard row-1 headers or 2-row checklist headers."""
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


def check_github_commit(repo: str, sha: str, token: str | None) -> str:
    if not repo or "/" not in repo or not SHA_RE.match(sha):
        return "invalid_format"
    if not token:
        return "format_ok_no_token"

    url = f"https://api.github.com/repos/{repo}/commits/{sha}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "sast-sha-auditor",
        "Authorization": f"Bearer {token}",
    }
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return "verified" if resp.status == 200 else f"http_{resp.status}"
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return "not_found"
        if exc.code == 403:
            return "rate_limited_or_forbidden"
        return f"http_{exc.code}"
    except Exception:
        return "network_error"


def choose_target_sheet(wb: openpyxl.Workbook, preferred: str | None) -> Any:
    if preferred and preferred in wb.sheetnames:
        return wb[preferred]
    for name in ("validation_candidates", "record_verification_checklist"):
        if name in wb.sheetnames:
            return wb[name]
    return wb.active


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit candidate SHAs in workbook.")
    parser.add_argument("source_workbook")
    parser.add_argument("audited_workbook")
    parser.add_argument("--reviewer", default="ALL")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--sheet", default=None)
    parser.add_argument("--skip-network", action="store_true")
    args = parser.parse_args()

    src_path = Path(args.source_workbook)
    dst_path = Path(args.audited_workbook)

    wb = openpyxl.load_workbook(src_path)
    ws = choose_target_sheet(wb, args.sheet)

    header_row, col_map = detect_header_row(ws)
    data_start = header_row + 1

    repo_col = find_col(col_map, ["github_repo", "repo", "repository"])
    parent_col = find_col(col_map, ["parent_sha", "pre_fix_sha", "vulnerable_sha"])
    fixed_col = find_col(col_map, ["fixed_sha", "post_fix_sha", "patched_sha"])
    reviewer_col = find_col(col_map, ["reviewer", "assigned_to", "owner"])

    # Ensure audit status columns exist at the end of the sheet
    status_headers = {
        "audit_parent_sha_status": find_col(col_map, ["audit_parent_sha_status"]),
        "audit_fixed_sha_status": find_col(col_map, ["audit_fixed_sha_status"]),
        "audit_ready": find_col(col_map, ["audit_ready"]),
    }
    next_col = ws.max_column + 1
    for h_name, existing_idx in status_headers.items():
        if existing_idx is None:
            ws.cell(header_row, next_col, h_name)
            status_headers[h_name] = next_col
            next_col += 1

    token = None if args.skip_network else (
        os.environ.get("BENCHMARK_REPO_TOKEN") or os.environ.get("GITHUB_TOKEN")
    )

    reviewer_filter = (args.reviewer or "ALL").strip().lower()
    tasks: list[tuple[int, str, str, str]] = []

    for r in range(data_start, ws.max_row + 1):
        repo = str(ws.cell(r, repo_col).value or "").strip() if repo_col else ""
        parent_sha = str(ws.cell(r, parent_col).value or "").strip() if parent_col else ""
        fixed_sha = str(ws.cell(r, fixed_col).value or "").strip() if fixed_col else ""

        if reviewer_col and reviewer_filter not in ("", "all"):
            rev_val = str(ws.cell(r, reviewer_col).value or "").strip().lower()
            if rev_val and rev_val != reviewer_filter:
                ws.cell(r, status_headers["audit_ready"], "filtered_out")
                continue

        if not repo and not parent_sha and not fixed_sha:
            continue
        tasks.append((r, repo, parent_sha, fixed_sha))

    results: dict[int, tuple[str, str, str]] = {}

    def _audit_row(item: tuple[int, str, str, str]) -> tuple[int, str, str, str]:
        row_idx, repo, p_sha, f_sha = item
        p_status = check_github_commit(repo, p_sha, token) if p_sha else "missing_sha"
        f_status = check_github_commit(repo, f_sha, token) if f_sha else "missing_sha"
        ok_states = {"verified", "format_ok_no_token", "rate_limited_or_forbidden"}
        p_ok = p_status in ok_states
        f_ok = f_status in ok_states
        ready = "true" if (repo and (p_ok or f_ok)) else "false"
        return row_idx, p_status, f_status, ready

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        for row_idx, p_st, f_st, ready in pool.map(_audit_row, tasks):
            results[row_idx] = (p_st, f_st, ready)
            ws.cell(row_idx, status_headers["audit_parent_sha_status"], p_st)
            ws.cell(row_idx, status_headers["audit_fixed_sha_status"], f_st)
            ws.cell(row_idx, status_headers["audit_ready"], ready)

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(dst_path)

    summary = {
        "source": str(src_path),
        "output": str(dst_path),
        "sheet": ws.title,
        "audited_rows": len(results),
        "ready_rows": sum(1 for _, _, ready in results.values() if ready == "true"),
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
