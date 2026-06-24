# dtrack_triage.py

Bulk-update vulnerability analyses in [Dependency-Track](https://dependencytrack.org/)
across **all projects** for a list of vulnerabilities you specify by CVE / `vulnId`.

Three actions:

| Action       | Effect                                                            |
|--------------|-------------------------------------------------------------------|
| `triage`     | Sets the analysis state of each matching finding (default **IN_TRIAGE**; choose another with `--state`) |
| `suppress`   | Marks each matching finding as **suppressed**                     |
| `unsuppress` | Clears the **suppressed** flag on each matching finding           |

The script walks every project, fetches its findings, keeps the ones whose
`vulnId` (e.g. `CVE-2021-44228`, `GHSA-xxxx-xxxx-xxxx`) is in your list, and
applies the action through `PUT /api/v1/analysis`.

You can optionally restrict the run to specific projects by name with
`--project` / `--projects-file`; without them, all projects are processed.

## Requirements

- Python 3.8+
- `requests`

```bash
pip install requests
```

## Configuration (environment variables)

| Variable         | Description                                                        |
|------------------|--------------------------------------------------------------------|
| `DTRACK_URL`     | Base URL of your Dependency-Track API server, e.g. `https://dtrack.example.com`. The script adds `/api` automatically if missing. |
| `DTRACK_API_KEY` | API key for a team with the right permissions (see below).         |

```bash
export DTRACK_URL="https://dtrack.example.com"
export DTRACK_API_KEY="odt_xxxxxxxxxxxxxxxxxxxxxxxx"
```

### Required API-key permissions

- `VIEW_PORTFOLIO` — list projects and read findings
- `VULNERABILITY_ANALYSIS` — write analysis decisions

## Usage

```
python dtrack_triage.py {triage|suppress|unsuppress} [options]
```

Provide vulnerabilities with `--vuln` (repeatable) and/or `--vuln-file`.
Optionally limit the scope to certain projects with `--project` (repeatable)
and/or `--projects-file`.

| Option                | Description                                                          |
|-----------------------|----------------------------------------------------------------------|
| `--state STATE`       | Analysis state for the `triage` action (default `IN_TRIAGE`). One of `NOT_SET`, `IN_TRIAGE`, `EXPLOITABLE`, `FALSE_POSITIVE`, `NOT_AFFECTED`, `RESOLVED`. Ignored by `suppress`/`unsuppress`. |
| `--vuln VULN_ID`      | A vulnerability ID to match. Repeat for several.                     |
| `--vuln-file PATH`    | Text file, one vulnerability ID per line (`#` comments allowed).     |
| `--project NAME`      | Restrict to this project name (exact match). Repeat for several. Default: all projects. |
| `--projects-file PATH`| Text file, one project name per line (`#` comments allowed).         |
| `--comment TEXT`     | Audit comment attached to every change. Has a sensible default.      |
| `--dry-run`          | Show what *would* change without writing anything.                   |
| `--force`            | Apply even to findings already in the desired state.                 |
| `--include-inactive` | Also process inactive projects (default: active only).               |
| `--timeout SECONDS`   | Per-request HTTP timeout (default 60).                               |
| `--sleep SECONDS`     | Pause between writes to rate-limit the server (default 0).           |

## Examples

Preview setting two CVEs to **in triage** everywhere (no changes made):

```bash
python dtrack_triage.py triage \
  --vuln CVE-2021-44228 \
  --vuln CVE-2022-22965 \
  --dry-run
```

Apply the triage state for real, with a custom comment:

```bash
python dtrack_triage.py triage \
  --vuln CVE-2021-44228 \
  --comment "Tracking Log4Shell remediation – ticket SEC-123"
```

Mark a CVE as **not affected** fleet-wide (any analysis state can be set with
`--state`):

```bash
python dtrack_triage.py triage \
  --vuln CVE-2021-44228 \
  --state NOT_AFFECTED \
  --comment "Vulnerable class not on classpath"
```

Triage a CVE, but only in two named projects:

```bash
python dtrack_triage.py triage \
  --vuln CVE-2021-44228 \
  --project "payments-api" \
  --project "checkout-service"
```

**Suppress** a list of vulnerabilities read from a file, limited to the
projects listed in another file:

```bash
python dtrack_triage.py suppress \
  --vuln-file accepted-risks.txt \
  --projects-file my-projects.txt
```

`accepted-risks.txt`:

```
# Vulnerabilities accepted / false positives to suppress fleet-wide
CVE-2020-15250
GHSA-jfh8-c2jp-5v3q
CVE-2019-10086
```

**Unsuppress** a CVE everywhere (e.g. it was suppressed by mistake or a fix is
no longer in place):

```bash
python dtrack_triage.py unsuppress --vuln CVE-2019-10086
```

## Behaviour notes

- **Matching is by `vulnId`** (CVE / GHSA / etc.), case-sensitive, exactly as
  Dependency-Track stores it.
- Findings already in the desired state are **skipped** unless you pass
  `--force`.
- Suppressed findings are included when scanning, so `triage` can also act on
  previously-suppressed items if they match.
- **Project matching is by exact name** (case-sensitive, version ignored). A
  warning is printed for any requested project name that wasn't found, which
  helps catch typos or names hidden by the active-only default.
- The script exits `0` on success, `1` if any API errors occurred, `2` on
  configuration errors (missing env vars or empty vuln list).

## Recommended workflow

1. Run with `--dry-run` first and review the listed changes.
2. Re-run without `--dry-run` to apply.
