# shared-workflows

Reusable GitHub Actions workflows for Nocrus repositories. Public so that both
private and public repositories can call them: a public repository can only
call reusable workflows held in a public repository.

Nothing here uses or needs a secret.

## Secret scan (gitleaks)

`.github/workflows/gitleaks-reusable.yml` scans the commits a pull request or a
push introduces for secrets, using the open-source
[gitleaks](https://github.com/gitleaks/gitleaks) binary (MIT), pinned by version
and SHA-256. It never scans the full history.

What it does, in short:

- Scans only the new commits, commit by commit, and once more as the single
  net change the range makes to the base (this catches a secret that reaches a
  scanned path only through a merge).
- Uses gitleaks' default rules with the three file-type exclusions removed
  (images, fonts, documents and binaries), so a secret in such a file is not
  skipped. Lock files, `go.sum`, vendored directories and `node_modules` stay
  excluded on purpose.
- Reads exceptions only from `.gitleaksignore` as it is on the **base** (the
  pull request's base commit, or the previous tip for a push). A pull request
  cannot allow-list its own finding, and an inline `gitleaks:allow` comment or a
  `.gitleaks.toml` in the repository is ignored.
- Redacts secret values in the log and job summary. Nothing is uploaded.
- Fails closed if the commit range cannot be established.

### Calling it

Private repository:

```yaml
name: Secret scan (gitleaks)
on:
  pull_request_target:
    # 'edited' too: changing a pull request's base branch is an 'edited' event
    types: [opened, synchronize, reopened, edited]
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  gitleaks:
    uses: nocrusltd/shared-workflows/.github/workflows/gitleaks-reusable.yml@<full commit SHA on main>
    with:
      runs-on: ubuntu-latest
```

`pull_request_target` runs the caller from the repository's default branch, so
a pull request cannot edit or remove the scanner that checks it. That trigger is
safe here only because the workflow executes nothing from the pull request,
uses no secrets and has a read-only token.

Public repository: use `pull_request` instead of `pull_request_target`. GitHub
blocks `pull_request_target` by default in public repositories from
2026-12-02 unless an Actions event policy allows it. Under `pull_request` a
fork's pull request gets a read-only token and no secrets; the trade-off is that
the pull request's own copy of the caller runs, so review changes to it.

Set `push.branches` to the repository's default branch.

### Pinning

Always reference the workflow at a **full commit SHA** on `main`, never a
branch or tag. To take a newer version, change the SHA in a reviewed pull
request.

The check name a calling repository sees is
`gitleaks / gitleaks (new commits only)`.

### When it finds something

Remove the secret from the branch history (amend or rebase, not a follow-up
commit) and rotate it. A proven false positive is allow-listed by its
fingerprint (`[commit:]file:rule:line`) in `.gitleaksignore`, merged in its own
change first, because the scan reads that file from the base.

Merging the exception does not re-run the pull request's scan, and re-running
the old run reuses the old base. Push a new commit to the pull request's branch
(an empty commit is enough; it keeps the finding's commit fingerprint) so a new
scan runs against the base that now holds the exception.

### Running it by hand

The workflow header gives the exact commands for both passes. Work in a
disposable clone and delete its working-tree `.gitleaksignore` first.

### Tests

`scripts/test-gitleaks-shared.sh .github/workflows/gitleaks-reusable.yml` runs
the scan step against throwaway repositories, with tokens generated at run time
(needs gitleaks at the pinned version, `jq`, and `python3` with PyYAML). CI runs
it on every change to the workflow or the test.

### Known limits

- New commits only; history is not rescanned.
- A required check is matched by name, so another workflow could report a
  passing job of the same name. Require review of `.github/workflows/`.
- A squash merge changes commit ids, so an allow-listed finding can be reported
  again by the push scan on the default branch. It is loud, not silent.

## Licence

MIT. See `LICENSE`.

## Workflow security scan (zizmor) and vulnerability / IaC scan (Trivy)

`.github/workflows/zizmor-reusable.yml` scans a repository's GitHub Actions
workflows with [zizmor](https://github.com/zizmorcore/zizmor) (MIT): template
injection, unpinned actions, excessive permissions, credential persistence,
dangerous triggers and so on.

`.github/workflows/trivy-reusable.yml` scans a repository with
[Trivy](https://github.com/aquasecurity/trivy) (Apache-2.0): dependency
vulnerabilities from lock files and manifests, and misconfiguration in
Dockerfiles, Kubernetes manifests, Helm charts and Terraform. It can also scan
a built image (`image-ref`). Secret scanning stays with the gitleaks workflow.

Both binaries are pinned by version and SHA-256, and both workflows use only a
read-only token and no repository secret.

### Report-only first

Both start **report-only**: findings go to the job summary and a report
artifact (`zizmor-report`, `trivy-report`; JSON and SARIF, kept 30 days), and
the job passes. A tool or download error (for example a failed vulnerability
database download) also leaves the job passing, with a "scan did not
complete" warning in the summary, so a report-only scan never fails a build.
In blocking mode both findings and tool errors fail the job. Fix or triage the findings, then switch a repository to
blocking.

### Calling them

Same file for private and public repositories:

```yaml
name: Security scans (zizmor, Trivy)
on:
  pull_request:
    # 'edited' too: changing a pull request's base branch is an 'edited' event
    types: [opened, synchronize, reopened, edited]
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  zizmor:
    uses: nocrusltd/shared-workflows/.github/workflows/zizmor-reusable.yml@<full commit SHA on main>
  trivy:
    uses: nocrusltd/shared-workflows/.github/workflows/trivy-reusable.yml@<full commit SHA on main>
```

`pull_request` is enough here: both tools only read files and need no secret.
Set `push.branches` to the repository's default branch.

Inputs (all optional):

| Workflow | Input | Default | Meaning |
|---|---|---|---|
| both | `runs-on` | `ubuntu-latest` | Runner label (Linux x64) |
| both | `blocking` | `false` | Fail the job on findings at or above the threshold |
| zizmor | `min-severity` | `low` | `informational`, `low`, `medium` or `high` |
| trivy | `severity` | `HIGH,CRITICAL` | Comma list of Trivy severities counted |
| trivy | `image-ref` | empty | Also scan this image |
| trivy | `ghcr-auth` | `false` | Log in to ghcr.io with the job token (caller grants `packages: read`) |
| trivy | `trivy-server` | empty | URL of a Trivy server for the repository scan (`https://host[:port]`; `http` only for localhost or a Kubernetes service name); see below |

### Trivy server (self-hosted runners)

A standalone scan downloads the vulnerability database every run and unpacks
it to about 1.8 GB on the runner's disk. On self-hosted runners that share a
disk with other workloads, pass `trivy-server` with the URL of a Trivy server
(`trivy server`) the runner can reach. The repository scan then asks that
server, and the runner downloads only the misconfiguration checks (a few MB).

- Trivy analyses the files on the runner and sends the server the results,
  which the server keeps in its cache: file paths, dependency names and
  versions, and misconfiguration findings. Those findings carry **source
  excerpts**: the text of the lines each one points at. Point it only at a
  server you run.
- Over plain `http` that crosses the network unencrypted, and whoever can
  alter the traffic can alter the result. So the URL must be `https`, except
  where the traffic stays on one host or inside one cluster: `localhost` /
  `127.0.0.1`, and a Kubernetes service name (ending `.svc` or
  `.svc.cluster.local`). Any other `http` URL is refused.
- The server is used only while it reports a vulnerability database no more
  than 72 hours old, and not dated more than five minutes in the future (five
  minutes allows for clock difference). A standalone scan always
  downloads the current one; a stale server would return fewer findings
  without failing. That is the server's own statement and cannot be checked
  from the runner, so whoever turns on `blocking` with a server is relying on
  that server being kept running and up to date.
- Every scan through the server gets a cache entry of its own, under a random
  name. Left alone, Trivy names the entry for a clean git checkout after the
  commit, and any client of the server can store an entry and can ask for the
  findings of an entry it can name: one that knew the commit could store an
  entry first, so that the scan reports that entry instead of the repository,
  or could ask for the scan's findings afterwards. The random name closes
  both, also between the repositories that share one server. For a clean git
  checkout the server keeps the entry after the scan, and Trivy's default
  file cache has no expiry, so the server's cache grows with every scan:
  clear it from time to time, or give the server a Redis cache with
  `--cache-ttl`.
- The scan does not depend on the server. If it does not answer, its database
  is too old, or the scan through it fails, the job scans standalone and says
  so in the log; the job summary names where the database came from.
- The image scan (`image-ref`) always runs standalone.

Leave it empty on GitHub-hosted runners.

### Making it blocking

1. Get the repository to zero findings at the chosen threshold (or record an
   accepted exception: zizmor supports inline `# zizmor: ignore[audit]`
   comments and a `zizmor.yml`; Trivy supports `.trivyignore`).
2. Set `blocking: true` on the job in a reviewed pull request.
3. Add the check names (`zizmor / zizmor (workflow security)`,
   `trivy / trivy (dependencies, IaC, image)`) to the branch rule's required
   status checks, so a pull request cannot drop the scan unreviewed.

### Code scanning (optional)

GitHub code scanning is free for public repositories; private repositories
need GitHub Advanced Security. To show results there, add a job to the caller:

```yaml
  zizmor-sarif:
    needs: zizmor
    if: always()
    runs-on: ubuntu-latest
    permissions:
      actions: read          # needed by upload-sarif in private repositories
      security-events: write
    steps:
      - uses: actions/download-artifact@<full commit SHA>
        id: report
        # No report when the scan did not complete; that must not fail the run.
        continue-on-error: true
        with:
          name: zizmor-report
      - uses: github/codeql-action/upload-sarif@<full commit SHA>
        # outcome, not conclusion: continue-on-error reports a failed download
        # as a successful conclusion, and a failed extraction can leave a
        # partial file.
        if: steps.report.outcome == 'success' && hashFiles('zizmor.sarif') != ''
        with:
          sarif_file: zizmor.sarif
          category: zizmor
```

The shared workflows themselves never ask for more than read access.
