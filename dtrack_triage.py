#!/usr/bin/env python3
"""
dtrack_triage.py

Bulk-update Dependency-Track vulnerability analyses across all projects.

Three actions are supported:

  triage      Set the analysis state of matching findings (default IN_TRIAGE;
              choose another with --state).
  suppress    Mark matching findings as suppressed (suppressed=true).
  unsuppress  Clear the suppressed flag on matching findings (suppressed=false).

A "matching" finding is one whose vulnerability ID (vulnId, e.g. CVE-2021-44228
or GHSA-xxxx-xxxx-xxxx) appears in the list of vulnerabilities you provide.

The script walks *every* project in the Dependency-Track instance, fetches the
findings for each, filters by your vulnerability list, and applies the chosen
action via PUT /api/v1/analysis.

Authentication and connection details come from environment variables; the
action, the vulnerability list and behavioural flags come from CLI arguments.

Environment variables
----------------------
  DTRACK_URL      Base URL of the Dependency-Track API server,
                  e.g. https://dtrack.example.com  (no trailing /api needed)
  DTRACK_API_KEY  API key with VULNERABILITY_ANALYSIS + VIEW_PORTFOLIO perms.

See the README for full usage details.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Dict, Iterable, List, Optional

import requests


# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

VALID_ANALYSIS_STATES = {
    "NOT_SET",
    "IN_TRIAGE",
    "EXPLOITABLE",
    "FALSE_POSITIVE",
    "NOT_AFFECTED",
    "RESOLVED",
}

DEFAULT_PAGE_SIZE = 100
DEFAULT_TIMEOUT = 60  # seconds, per HTTP request


# --------------------------------------------------------------------------- #
# API client
# --------------------------------------------------------------------------- #

class DependencyTrackClient:
    """Thin wrapper around the Dependency-Track REST API."""

    def __init__(self, base_url: str, api_key: str, timeout: int = DEFAULT_TIMEOUT):
        self.base_url = base_url.rstrip("/")
        if not self.base_url.endswith("/api"):
            self.api_root = self.base_url + "/api"
        else:
            self.api_root = self.base_url
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "X-Api-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        )

    # -- projects ---------------------------------------------------------- #

    def iter_projects(self, only_active: bool = True) -> Iterable[dict]:
        """Yield every project, transparently handling pagination."""
        page = 1
        while True:
            params = {
                "pageNumber": page,
                "pageSize": DEFAULT_PAGE_SIZE,
            }
            if only_active:
                # DT exposes an 'excludeInactive' filter on the project list.
                params["excludeInactive"] = "true"
            resp = self.session.get(
                f"{self.api_root}/v1/project",
                params=params,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            batch = resp.json()
            if not batch:
                break
            for project in batch:
                yield project
            if len(batch) < DEFAULT_PAGE_SIZE:
                break
            page += 1

    # -- findings ---------------------------------------------------------- #

    def get_findings(self, project_uuid: str, include_suppressed: bool = True) -> List[dict]:
        """Return all findings for a project."""
        params = {"suppressed": "true" if include_suppressed else "false"}
        resp = self.session.get(
            f"{self.api_root}/v1/finding/project/{project_uuid}",
            params=params,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()

    # -- analysis ---------------------------------------------------------- #

    def update_analysis(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
        analysis_state: Optional[str] = None,
        suppressed: Optional[bool] = None,
        comment: Optional[str] = None,
    ) -> dict:
        """PUT a new analysis for a (project, component, vulnerability) triple."""
        body: Dict[str, object] = {
            "project": project_uuid,
            "component": component_uuid,
            "vulnerability": vulnerability_uuid,
        }
        if analysis_state is not None:
            body["analysisState"] = analysis_state
        if suppressed is not None:
            body["suppressed"] = suppressed
        if comment:
            body["comment"] = comment

        resp = self.session.put(
            f"{self.api_root}/v1/analysis",
            json=body,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json() if resp.content else {}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def load_id_list(values: List[str], file_path: Optional[str]) -> set:
    """Build a set of identifiers from repeatable CLI args and/or a file.

    Used for both the vulnerability list and the project-name list. Lines in
    the file are stripped; blank lines and ``#`` comments are ignored.
    """
    items = {v.strip() for v in values if v.strip()}
    if file_path:
        with open(file_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    items.add(line)
    return items


def finding_vuln_id(finding: dict) -> Optional[str]:
    return (finding.get("vulnerability") or {}).get("vulnId")


def finding_uuids(finding: dict):
    comp = (finding.get("component") or {}).get("uuid")
    vuln = (finding.get("vulnerability") or {}).get("uuid")
    return comp, vuln


def is_already_done(finding: dict, action: str, target_state: Optional[str] = None) -> bool:
    """Skip findings that are already in the desired state."""
    analysis = finding.get("analysis") or {}
    if action == "suppress":
        return bool(analysis.get("isSuppressed"))
    if action == "unsuppress":
        return not analysis.get("isSuppressed")
    if action == "triage":
        return analysis.get("state") == target_state
    return False


# --------------------------------------------------------------------------- #
# Main workflow
# --------------------------------------------------------------------------- #

def run(args: argparse.Namespace) -> int:
    base_url = os.environ.get("DTRACK_URL")
    api_key = os.environ.get("DTRACK_API_KEY")
    if not base_url or not api_key:
        sys.stderr.write(
            "ERROR: DTRACK_URL and DTRACK_API_KEY environment variables must be set.\n"
        )
        return 2

    target_vulns = load_id_list(args.vuln or [], args.vuln_file)
    if not target_vulns:
        sys.stderr.write(
            "ERROR: no vulnerabilities supplied. Use --vuln and/or --vuln-file.\n"
        )
        return 2

    target_projects = load_id_list(args.project or [], args.projects_file)

    if args.action == "triage":
        analysis_state: Optional[str] = args.state
        suppressed: Optional[bool] = None
    elif args.action == "suppress":
        analysis_state = None
        suppressed = True
    else:  # unsuppress
        analysis_state = None
        suppressed = False

    client = DependencyTrackClient(base_url, api_key, timeout=args.timeout)

    mode = "DRY-RUN" if args.dry_run else "APPLY"
    action_label = f"{args.action}->{analysis_state}" if args.action == "triage" else args.action
    print(f"[{mode}] action={action_label}  vulns={sorted(target_vulns)}")
    if target_projects:
        print(f"[{mode}] projects={sorted(target_projects)}")
    else:
        print(f"[{mode}] projects=ALL")
    print(f"[{mode}] connecting to {client.api_root}\n")

    matched = 0
    changed = 0
    skipped = 0
    errors = 0
    projects_seen = 0
    projects_skipped = 0
    matched_project_names: set = set()

    try:
        projects = list(client.iter_projects(only_active=not args.include_inactive))
    except requests.HTTPError as exc:
        sys.stderr.write(f"ERROR: failed to list projects: {exc}\n")
        return 1

    for project in projects:
        p_uuid = project.get("uuid")
        p_name = project.get("name", "?")
        p_ver = project.get("version", "")
        label = f"{p_name} {p_ver}".strip()

        if target_projects and p_name not in target_projects:
            projects_skipped += 1
            continue
        projects_seen += 1
        matched_project_names.add(p_name)

        try:
            findings = client.get_findings(p_uuid, include_suppressed=True)
        except requests.HTTPError as exc:
            errors += 1
            sys.stderr.write(f"  ! {label}: failed to fetch findings: {exc}\n")
            continue

        for finding in findings:
            vid = finding_vuln_id(finding)
            if vid not in target_vulns:
                continue
            matched += 1
            comp_uuid, vuln_uuid = finding_uuids(finding)
            if not comp_uuid or not vuln_uuid:
                continue

            if not args.force and is_already_done(finding, args.action, analysis_state):
                skipped += 1
                print(f"  = {label}: {vid} already in desired state, skipping")
                continue

            if args.dry_run:
                changed += 1
                print(f"  ~ {label}: would {args.action} {vid}")
                continue

            try:
                client.update_analysis(
                    project_uuid=p_uuid,
                    component_uuid=comp_uuid,
                    vulnerability_uuid=vuln_uuid,
                    analysis_state=analysis_state,
                    suppressed=suppressed,
                    comment=args.comment,
                )
                changed += 1
                print(f"  + {label}: {args.action} {vid}")
                if args.sleep:
                    time.sleep(args.sleep)
            except requests.HTTPError as exc:
                errors += 1
                sys.stderr.write(f"  ! {label}: {vid}: update failed: {exc}\n")

    if target_projects:
        not_found = target_projects - matched_project_names
        if not_found:
            sys.stderr.write(
                "WARNING: these requested project names were not found "
                f"(check spelling / --include-inactive): {sorted(not_found)}\n"
            )

    print("\n--- summary ---")
    print(f"projects scanned : {projects_seen}")
    if target_projects:
        print(f"projects skipped (name filter): {projects_skipped}")
    print(f"findings matched : {matched}")
    print(f"{'would change' if args.dry_run else 'changed'}     : {changed}")
    print(f"skipped (already done): {skipped}")
    print(f"errors           : {errors}")

    return 1 if errors else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Bulk set Dependency-Track findings to IN_TRIAGE, suppress them, or "
            "unsuppress them, across all projects, for a list of vulnerabilities "
            "(by CVE/vulnId)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Connection is configured via environment variables:\n"
            "  DTRACK_URL      e.g. https://dtrack.example.com\n"
            "  DTRACK_API_KEY  API key with analysis + portfolio-view permissions\n"
        ),
    )
    parser.add_argument(
        "action",
        choices=["triage", "suppress", "unsuppress"],
        help=(
            "triage = set state to IN_TRIAGE; "
            "suppress = mark suppressed; "
            "unsuppress = clear the suppressed flag"
        ),
    )
    parser.add_argument(
        "--state",
        choices=sorted(VALID_ANALYSIS_STATES),
        default="IN_TRIAGE",
        help=(
            "Analysis state to set for the 'triage' action "
            "(default IN_TRIAGE). Ignored by suppress/unsuppress."
        ),
    )
    parser.add_argument(
        "--vuln",
        action="append",
        metavar="VULN_ID",
        help="Vulnerability ID to match (e.g. CVE-2021-44228). Repeatable.",
    )
    parser.add_argument(
        "--vuln-file",
        metavar="PATH",
        help="File with one vulnerability ID per line (# comments allowed).",
    )
    parser.add_argument(
        "--project",
        action="append",
        metavar="PROJECT_NAME",
        help=(
            "Restrict changes to this project name (exact match). Repeatable. "
            "If omitted (and no --projects-file), all projects are processed."
        ),
    )
    parser.add_argument(
        "--projects-file",
        metavar="PATH",
        help="File with one project name per line (# comments allowed).",
    )
    parser.add_argument(
        "--comment",
        default="Bulk update via dtrack_triage.py",
        help="Audit comment attached to each analysis change.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="List the changes that would be made without applying them.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Apply even to findings already in the desired state.",
    )
    parser.add_argument(
        "--include-inactive",
        action="store_true",
        help="Include inactive projects (default: active projects only).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"HTTP request timeout in seconds (default {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--sleep",
        type=float,
        default=0.0,
        help="Seconds to sleep between writes, to rate-limit (default 0).",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return run(args)
    except KeyboardInterrupt:
        sys.stderr.write("\nInterrupted.\n")
        return 130


if __name__ == "__main__":
    sys.exit(main())
