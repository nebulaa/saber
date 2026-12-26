# Saber in GitHub Actions

The composite action at the repository root (`action.yml`) runs a source scan and fails the job when Saber does. On a pull request it compares the head to a baseline it scanned itself from the base commit, so only new findings fail.

It does not check out the head. Check the repository out first, with credentials not left in the tree. The runner needs Linux, Docker and outbound network. The action installs Node 24.

## Example

Pin every action to a full commit, including this one. A tag can be moved. Do not use `uses: ./`: on `pull_request` that runs the action from the pull request, so the change under test can replace the gate.

The commit below does not exist until this action is on the default branch. Look it up; do not invent one.

```sh
gh api repos/nebulaa/saber/commits/main --jq .sha
```

```yaml
name: saber
on:
  pull_request:
  push:
    branches: [main]
concurrency:
  group: saber-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
# Default for every job. The scan job adds security-events, which a fork pull request does not receive.
permissions:
  contents: read
jobs:
  scan:
    name: scan
    runs-on: ubuntu-24.04
    permissions:
      contents: read # checkout, and the action's fetch of the base commit
      security-events: write # SARIF upload performed by the action
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 1
      - uses: nebulaa/saber@<commit> # full SHA from the command above; no version comment until a tag exists
        with:
          fail-on: high
```

No repository secret is required. The job's automatic `GITHUB_TOKEN` is used to fetch the base commit and, on same-repository pull requests, to upload SARIF. It is not passed to the scanners.

Require this check in branch protection. A pull request can still edit the workflow so the action never runs; reviewing workflow changes is what stops that. Do not switch the trigger to `pull_request_target`. That event runs the trusted workflow with a token that can write, and checking out the pull request head in that context is how repositories get taken over.

`merge_group` and `push` are not compared to a baseline. Every finding at `fail-on` and above fails the job.

## What a pull request runs

1. Fetch `github.event.pull_request.base.sha` from this repository (not from the fork) into `$RUNNER_TEMP/saber-base`. The commit id has to be 40 or 64 hex digits. Git hooks are disabled, and the token is not put in the remote URL or in `.git`.
2. `saber scan` that directory. Exit 0 (clean) and exit 2 (findings) are the only results a baseline may be built from.
3. `saber baseline --out $RUNNER_TEMP/saber-baseline.json`.
4. `saber scan` the head with `--baseline` pointing at that file.
5. `saber export sarif` and `saber report`, then `saber sbom` when the run has one. A source tree with no lockfile has no SBOM; that does not change the exit code. The artifact step ignores a missing file. SARIF or the HTML report failing to write does fail a scan that would otherwise exit 0.

Exit codes are Saber's: `0` clean, `1` error, `2` findings at or above `fail-on`, `4` incomplete coverage. The job fails on 1, 2 and 4. `allow-incomplete: true` turns a **head** exit 4 into success. It does not apply to the base scan. Saber returns 4 instead of 2 when coverage is incomplete, so that override can also let findings through. Prefer leaving it false.

A base scan that exits 1 or 4 does not write a baseline and does not scan the head. An empty or partial baseline would change which head findings fail, without saying the comparison was missing. The same refusal happens if `saber baseline` reports incomplete coverage, or if the file is empty after a base scan that found something.

The baseline path is outside the head tree. `loadBaselineFile` rejects a file that resolves inside the scanned directory, which is why the action never reads one from the checkout and has no input for a baseline path. Fingerprints are a hash of the relative path, rule, severity and line text, so the same line in the two directories is the same finding. A second identical line with the same rule counts as one new finding.

Runs and decisions in the local database are keyed by the absolute target path (`/home/runner/work/…` on a hosted runner). The action scans with a new database under `$RUNNER_TEMP` and passes the file baseline, so a previous job's acceptance or stored baseline cannot hide a finding. Known-exploited and malicious packages (`MAL-`) still fail when they are in the baseline.

A virtualenv, a file skipped as too large, or a tool that failed, timed out or was skipped makes exit 4. `skip-venv: true` is the only one of those the action can turn off, and only by saying so.

## Cost

Standard GitHub-hosted runners are [free for public repositories](https://docs.github.com/en/billing/concepts/product-billing/github-actions). In private repositories, runner time and the report and SBOM artifacts count against the plan's allowance. A pull request scans twice and downloads the scanners each run.

## Fork pull requests

Use `pull_request`, not `pull_request_target`. A pull request from a fork gets no secrets, and the token is read-only, so `security-events: write` is not actually granted. The action skips the SARIF upload in that case and says so. The check still fails on new findings. The HTML report and SBOM are still uploaded as the `saber-results` artifact, using the Actions runtime token rather than a `security-events` permission. Anyone who can read the workflow run can download them.

The base commit is fetched from the repository the workflow runs in, which for a fork pull request is the base repository. The pull request cannot substitute a different base.

## Downloading scanners

`saber tools pull` with no arguments downloads every lock file. That is several GB, and most of it is unused by a source scan. Groups are the file names in `locks/`:

```sh
saber tools pull [core|image|web|ai|cloud...]
saber tools pull                 # every group
saber tools pull core image ai   # what a source scan needs
```

| Group | Source scan | Why |
|---|---|---|
| `core` | yes | Opengrep (the `debian` image, the `opengrep` binary, `gitlab-rules`), Bandit, Kingfisher, OSV-Scanner, Syft, Checkov, Hadolint, zizmor. Also the `relay` image, which a source scan does not start. |
| `image` | yes | `modelaudit`, which runs when the tree has model files. The same file pins Grype. A source scan does not run Grype, and does not download its vulnerability database (about 4 GB, fetched only during an image scan). |
| `ai` | yes | `ai-python` and the wheels SkillSpector is installed from. Garak's wheels are in the same file and are downloaded too; Garak runs only for an `llm:` target. |
| `web` | no | Noir, ZAP, Nuclei, Schemathesis. |
| `cloud` | no | Prowler, Kubescape. |

Pulling only `core` is not enough. A tree with a model file or an agent skill then fails those tools, the scan exits 4, and the pull-request gate refuses to build a baseline.

The action's `pull` input is this list, space or comma separated, default `core image ai`. An unknown name is an error.

## What leaves the runner

Nothing in this list is a secret you configure. The automatic token stays on the runner; scanner containers are not given it.

| When | Where | What is sent |
|---|---|---|
| `npm ci` | `registry.npmjs.org` | Saber's own lockfile. Dev dependencies only, install scripts disabled. |
| `saber tools pull` | `ghcr.io`, `docker.io` (`debian`, `bridgecrew/checkov`, `python`, `alpine/socat`), `github.com` (Opengrep release), `gitlab.com` (SAST rules), `files.pythonhosted.org` (wheels) | Image pulls and locked files. No source from the checkout. |
| scan | `api.osv.dev` | Package names and versions, when a lockfile is scanned. Not source. |
| scan | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Nothing about the target. The whole KEV catalogue is downloaded. |
| scan | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | Nothing about the target. The whole EPSS file is downloaded. |
| upload | GitHub code scanning | The SARIF file: paths, lines, rule ids, titles. Same-repository runs only. |
| upload | Actions artifacts | The HTML report and the SBOM (package names and versions). Kept with the workflow run. |

`--offline` skips OSV-Scanner and the KEV and EPSS downloads. A tool that needed the network is then skipped, which is exit 4. The gate is meant to run online.

The `upload-sarif` input decides whether SARIF is sent. The default, `auto`, uploads only from public repositories. For a private repository with code scanning enabled, set it to `true`; without code scanning the upload fails, and that step fails the job even when the scan was clean. Uploading needs `security-events: write`; drop that permission if you never upload. The scan step's result is the gate; a failed upload is a separate error.

## Pins

Checked with `gh api`, not copied from a changelog:

| Action | Commit | Tag |
|---|---|---|
| `actions/checkout` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | `v7.0.1` |
| `actions/setup-node` | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` | `v7.2.0` |
| `github/codeql-action` (`upload-sarif`) | `536ab0cf61cdc964bbc218ac93b5274e7c297b2c` | `v4.39.7` (annotated tag; the tag object is not the commit) |
| `actions/upload-artifact` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | `v7.0.2` |
