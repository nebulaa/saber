# Saber research 01: Plan/Design and Build/Code tooling

Research date: 2026-12-26.

## 0. How to read this

**What was verified**
- Repo license, archived flag, latest release and date come from the GitHub API on 2026-12-26.
- Commands come from each project's README, docs or CLI source. **None of them were executed.** Treat them as "documented", then smoke-test each in Saber's CI.
- Docker images marked ✓ answered a Docker Hub or GHCR registry query. That proves the repo exists, not that its contents are safe.
- **(unv)** means from general knowledge or secondary sources and not re-checked.

**Maintenance column:** `version (release date)`.

**Licence flags:** 🔴 non-commercial, source-available or commercial terms; 🟠 AGPL; 🟡 GPL or other copyleft, or restricted content. Running a GPL or AGPL tool as an unmodified subprocess or container is usually manageable. Bundling, modifying or offering it as a service needs legal review.

## 1. Read this first: findings that change the design

1. **Security scanners were themselves attacked in 2026.**
   - **Trivy** (CVE-2026-33634, [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)): malicious binary `v0.69.4` (19 Mar), malicious Docker Hub images `0.69.5` and `0.69.6` (22 Mar), 76 of 77 `trivy-action` tags and all `setup-trivy` tags hijacked. Digest-pinned images were unaffected. Current `v0.77.0` is marked immutable on GitHub.
   - **Checkmarx KICS**: GitHub Action hijacked (Mar) and official `checkmarx/kics` Docker Hub tags overwritten (22 Apr) with a binary that exfiltrated scan output ([Docker](https://www.docker.com/blog/trivy-kics-and-the-shape-of-supply-chain-attacks-so-far-in-2026/), [Checkmarx](https://checkmarx.com/blog/checkmarx-security-update-april-22/)).
   - **LiteLLM** `1.82.7` and `1.82.8` on PyPI were trojaned in the same campaign (secondary sources). This matters for LLM-based tools that depend on it, including STRIDE GPT.
2. **Scanners executing code from the scanned repo is a recurring bug class.** Saber is agent-driven and will scan untrusted repos, so set these minimum versions:

   | Tool | Minimum | Issue |
   |---|---|---|
   | Opengrep | ≥1.30.2, use 2.x | cwd Python module execution; Windows `git.exe` hijack |
   | Betterleaks | ≥1.10.0, use 2.x | Git textconv RCE |
   | cdxgen | ≥13.11.0 | Project code execution on dependency install; registry token redirect |
   | Trivy | ≥0.71.1 | Path traversal via crafted DB or artifact |
   | zizmor | current | Debug log printed GitHub credentials (Jul 2026) |
   | picklescan | ≥1.0.4 | Critical blocklist bypasses |

3. **Licence traps:** CodeQL, Semgrep-maintained rules, Brakeman, Bearer, Docker Scout are restricted. TruffleHog, Safe Chain, Renovate, MegaLinter, Slither, Trail of Bits rules are AGPL.
4. **Churn:** Gitleaks is feature-frozen. **Betterleaks v2 removed SARIF** and changed its CLI. `opengrep-rules`, Terrascan, Nosey Parker, LicenseFinder, LLM Guard, `jeremylong/DependencyCheck` (old location) and OWASP/SAMM (old location) are archived.

### Execution policy for Saber (recommended)
- Pin every tool by **image digest or release-asset SHA-256**. Never `latest`, never a mutable tag. Verify cosign signatures where published. Delay new versions by a cooldown (e.g. 7 days).
- Run scanners in a container with the repo mounted **read-only**, no host credentials, no Docker socket, and `--network=none` after DB sync.
- Do not let the scanned repo configure the scanner. Pass Saber-owned config files and ignore files; report repo-local suppressions as findings.
- Treat all scanner output (messages, file names, snippets) as **untrusted input to the agent** (prompt injection).
- Always redact secrets before output reaches the LLM.
- Use one internal findings schema. Ingest SARIF 2.1.0 and native JSON; keep CycloneDX 1.6+ for SBOM and VEX.

---

## 2. Threat modeling (Design)

| Tool | Repo | Licence | Maintenance | Install / image | Headless command | Output | Input |
|---|---|---|---|---|---|---|---|
| grill-threat-model | https://github.com/nebulaa/grill-me-threat-model | 🔴 **No LICENSE file** (README says "use and adapt freely") | 2 commits, last push 2026-05-23, no releases | Copy `.cursor/skills/grill-threat-model` | None. Interactive agent skill | Markdown + YAML frontmatter | Repo code and architecture docs |
| STRIDE GPT | https://github.com/mrwadams/stride-gpt | MIT | v0.21.0 (2026-11-07) | `pip install stride-gpt`; UI-only image `mrwadams/stridegpt` | `stride-gpt analyze . -y -o tm.sarif -f sarif` (or `-f json`) | SARIF, JSON, MD, HTML | Codebase; `quick -i desc.txt` for text (md/html only) |
| Threagile | https://github.com/Threagile/threagile | MIT | **Last release v0.9.1 (2024-07)**; code pushed 2026, image stale | Build from source (Go); `threagile/threagile` ✓ (2024) | Source build: `threagile analyze-model --model m.yaml --output out/` | risks/stats/assets JSON, PDF, XLSX, DFD. No SARIF found | YAML architecture model |
| pytm | https://github.com/OWASP/pytm | MIT | v1.4.1 (2026-11-01) | `pip install pytm`; Graphviz for DFDs | `python tm.py --json tm.json` | JSON, DFD, sequence, report | Python model (executes code) |
| Threat Dragon | https://github.com/OWASP/threat-dragon | Apache-2.0 | v2.6.2 (2026-05) | Web/desktop; `threatdragon/owasp-threat-dragon` ✓ | **No headless CLI found** | JSON model files | GUI diagrams |
| Open Threat Model (format) | https://github.com/iriusrisk/OpenThreatModel | CC-BY-SA-4.0 | 0.2.0 (2023), slow | Spec only | n/a | OTM YAML/JSON | Interchange format |

Notes on the STRIDE GPT release notes: evidence-verified citations per threat, ATT&CK and ATLAS mapping, resumable runs, and local-model support (LM Studio). It sends code to the configured LLM provider.

### grill-threat-model assessment
**Strengths**
- Separates `response` (decision) from `mitigation-state` (verified in code). This is the most useful idea for an agent suite.
- Requires file and line evidence for existing controls and has a promotion gate before "fully mitigated".
- Resumable session state, versioning on architecture drift (>25% threshold), and a planned-vs-implemented split.

**Gaps for Saber**
- Interactive by design (`disable-model-invocation: true`, one question at a time). Needs a non-interactive draft mode with "provisional" assumptions.
- Markdown only. Add a generated `threats.json` and SARIF export keyed on `TM-NNN`.
- Cursor-specific paths. Repackage as an agent-neutral skill.
- STRIDE only. Add LINDDUN (privacy) and OWASP LLM / agentic lists for AI systems.
- Add a LICENSE file (Apache-2.0 or MIT) before embedding.

**Default:** grill-threat-model workflow and data model as Saber's native `saber threat` skill, with STRIDE GPT as an optional unattended first-pass generator. Offer pytm or Threagile only to users who want deterministic model-as-code checks in CI (pytm has the fresher releases).

## 3. Security requirements

| Source | Repo | Licence | Maintenance | Machine-readable form |
|---|---|---|---|---|
| **OWASP ASVS 5.0.0** | https://github.com/OWASP/ASVS | CC-BY-SA-4.0 | 5.0.0 (2025-05-30), `latest` assets rebuilt 2026-12 | JSON, flat JSON, CSV, CycloneDX (`*.cdx.json`) release assets |
| OWASP MASVS | https://github.com/OWASP/masvs | CC-BY-SA-4.0 | pushed 2026-12 | Repo files (mobile) |
| OWASP SAMM | https://github.com/owaspsamm/core | CC-BY-SA-4.0 | pushed 2026-10 | YAML model (unv) |
| Proactive Controls | https://github.com/OWASP/www-project-proactive-controls | CC-BY-SA-4.0 | pushed 2026-06 | Markdown |
| Cornucopia | https://github.com/OWASP/cornucopia | CC-BY-SA-4.0 | pushed 2026-12 | Card-deck data for requirement elicitation |
| SecurityRAT | https://github.com/SecurityRAT/SecurityRAT | check (non-standard) | v1.9.2 (2025-08), low activity | Web app |

**Default:** ship ASVS 5.0 JSON as the requirements catalogue. The agent picks a level (L1/L2/L3), filters by architecture, writes `security-requirements.yaml`, and links each item to threat IDs, rules and tests. No good open-source headless requirements tool was found, so build this natively. Keep CC-BY-SA attribution and share-alike on derived catalogues.

## 4. SAST

### 4.1 Engines

| Tool | Repo | Licence | Maintenance | Install / image | Headless command | Output | Targets |
|---|---|---|---|---|---|---|---|
| **Opengrep** | https://github.com/opengrep/opengrep | LGPL-2.1 | v2.2.0 (2026-12-16) | Signed release binaries or `install.sh`; no official image found | `opengrep scan -f rules/ --sarif-output=r.sarif src/` (`--json` for JSON) | SARIF, JSON | Source, many languages |
| Semgrep CE | https://github.com/semgrep/semgrep | LGPL-2.1 engine; 🔴 rules under Semgrep Rules License v1.0 (internal use only) | v1.190.0 (2026-12-17) | `pip install semgrep`; `semgrep/semgrep` ✓ | `semgrep scan --config rules/ --sarif --output r.sarif --metrics=off` | SARIF, JSON | Source |
| CodeQL | https://github.com/github/codeql-cli-binaries | 🔴 Queries MIT, **CLI proprietary**: free for OSI-licensed codebases and research; private code in CI needs GitHub Code Security | v2.27.7 (2026-12-14) | Bundle download | `codeql database create db --language=python` then `codeql database analyze db --format=sarif-latest --output=r.sarif` | SARIF | Source; compiled languages need a build |
| Joern | https://github.com/joernio/joern | Apache-2.0 | v4.0.719 (2026-12-25) | Release installer | `joern-scan src/` (text) or scripted queries (unv) | Custom/JSON | CPG for C/C++, Java, JS, Python, binaries |
| SonarQube Community | https://github.com/SonarSource/sonarqube | LGPL-3.0 server; 🔴 analyzers source-available SSAL (unv) | 26.12 (2026-12) | Server + scanner | Needs a server | API JSON | Not a fit for a CLI suite |
| Bearer | https://github.com/Bearer/bearer | 🔴 Elastic License 2.0 (no managed service) | v2.1.3 (2026-10-28) | script/brew; `bearer/bearer` | `bearer scan . --format sarif --output r.sarif` | SARIF, JSON | SAST + data-flow/privacy |

### 4.2 Rules (a separate licence problem)
- `opengrep/opengrep-rules` is **archived** and carries Commons Clause + LGPL-2.1 (no selling).
- `semgrep/semgrep-rules` is internal-use only. Do not bundle. A user may fetch it for their own internal use.
- Permissive options: [AikidoSec/opengrep-rules](https://github.com/AikidoSec/opengrep-rules) (MIT), [elttam/semgrep-rules](https://github.com/elttam/semgrep-rules) (MIT), [0xdea/semgrep-rules](https://github.com/0xdea/semgrep-rules) (MIT, C/C++), [GitLab sast-rules](https://gitlab.com/gitlab-org/security-products/sast-rules) (API reports MIT; check per-rule headers).
- Copyleft: [trailofbits/semgrep-rules](https://github.com/trailofbits/semgrep-rules) 🟠 AGPL-3.0.
- Coverage and precision of the permissive sets were **not benchmarked**. Budget for Saber-owned rules.

### 4.3 Per language

| Language | Tool | Licence / maintenance | Headless command |
|---|---|---|---|
| Python | [Bandit](https://github.com/PyCQA/bandit) | Apache-2.0, 1.9.4 (2026-02) | `pip install "bandit[sarif]"; bandit -r . -f sarif -o r.sarif`; image `ghcr.io/pycqa/bandit/bandit` ✓ |
| Go | [gosec](https://github.com/securego/gosec) | Apache-2.0, v2.31.0 (2026-12) | `gosec -fmt sarif -out r.sarif ./...`; `ghcr.io/securego/gosec` ✓ |
| JS/TS | [eslint-plugin-security](https://github.com/eslint-community/eslint-plugin-security) | Apache-2.0, 4.2.1 (2026-10) | ESLint with a SARIF formatter (unv); noisy. [njsscan](https://github.com/ajinabraham/njsscan) LGPL-3.0: `njsscan --sarif -o r.sarif .` (unv) |
| Java/Kotlin (bytecode) | [SpotBugs](https://github.com/spotbugs/spotbugs) + [FindSecBugs](https://github.com/find-sec-bugs/find-sec-bugs) | LGPL-2.1 / LGPL-3.0; 4.10.5 (2026-10) / 1.14.0 (2025-06) | `spotbugs -textui -pluginList findsecbugs.jar -sarif=r.sarif app.jar` (unv syntax) |
| Java (source) | [PMD](https://github.com/pmd/pmd) | BSD-style, 7.30.0 (2026-11) | `pmd check -d src -R rulesets/java/quickstart.xml -f sarif -r r.sarif` (unv) |
| Kotlin | [detekt](https://github.com/detekt/detekt) | Apache-2.0, active | SARIF report option (unv); quality-focused |
| Ruby | [Brakeman](https://github.com/presidentbeef/brakeman) | 🔴 **Brakeman Public Use License: commercial use needs a paid licence**; v8.1.1 (2026-11) | `brakeman -f sarif -o r.sarif` (unv). Opt-in only |
| PHP | [Psalm](https://github.com/vimeo/psalm) taint analysis | MIT, 7.52.0 (2026-12) | `psalm --taint-analysis --report=r.sarif` (unv). phpcs-security-audit is stale (2019) |
| C#/.NET | Roslyn analyzers (.NET SDK) | MIT (unv) | `dotnet build /p:ErrorLog=r.sarif` (unv; runs the build). security-code-scan is stale (2022) |
| C/C++ | [Cppcheck](https://github.com/danmar/cppcheck), [Flawfinder](https://github.com/david-a-wheeler/flawfinder) | 🟡 GPL-3.0 (2.23) / GPL-2.0 (2.0.20) | `flawfinder --sarif src/` (unv) |
| Rust | [Clippy](https://github.com/rust-lang/rust-clippy), [cargo-geiger](https://github.com/geiger-rs/cargo-geiger) | Apache-2.0 / check | `cargo clippy --message-format=json` (runs build scripts) |
| Elixir | [Sobelow](https://github.com/sobelow/sobelow) | Apache-2.0, active | `mix sobelow --format json` |
| Shell | [ShellCheck](https://github.com/koalaman/shellcheck) | 🟡 GPL-3.0, 0.12.0 (2026-12) | `shellcheck -f json *.sh` |
| Mobile | [mobsfscan](https://github.com/MobSF/mobsfscan) | LGPL-3.0, active | `mobsfscan --sarif -o r.sarif .` (unv) |
| Solidity | [Slither](https://github.com/crytic/slither) | 🟠 AGPL-3.0, active | `slither . --sarif r.sarif` (unv) |

**Default:** Opengrep + permissive and Saber-owned rules as the universal engine. Add Bandit and gosec automatically when those languages are detected. Make CodeQL an opt-in adapter that checks licence eligibility. An LLM triage and review pass is a separate Saber layer ([claude-code-security-review](https://github.com/anthropics/claude-code-security-review), MIT, is a reference design).

## 5. SCA / dependencies

| Tool | Repo | Licence | Maintenance | Install / image | Headless command | Output | Targets |
|---|---|---|---|---|---|---|---|
| **OSV-Scanner** | https://github.com/google/osv-scanner | Apache-2.0 | v2.8.1 (2026-12-22) | binary/brew/go; `ghcr.io/google/osv-scanner` ✓ | `osv-scanner scan source -r . --format sarif --output-file r.sarif` | SARIF, JSON, CycloneDX | Lockfiles, dirs, SBOM, images (`scan image`) |
| **Grype** | https://github.com/anchore/grype | Apache-2.0 | v0.124.0 (2026-12-17) | binary/brew; `ghcr.io/anchore/grype` ✓ | `grype sbom:sbom.cdx.json -o sarif --file r.sarif` | SARIF, JSON, CycloneDX | SBOM, dir, image |
| **Trivy** | https://github.com/aquasecurity/trivy | Apache-2.0 (incident, see §1) | v0.77.0 (2026-12-01) | binary; `aquasec/trivy` ✓, `ghcr.io/aquasecurity/trivy` ✓ | `trivy fs --scanners vuln,license --format sarif --output r.sarif .` | SARIF, JSON, CycloneDX, SPDX | fs, repo, image, k8s, SBOM |
| OWASP dep-scan | https://github.com/owasp-dep-scan/dep-scan | MIT | v7.0.0 (2026-12-25, **very new major**) | `pip install owasp-depscan`; `ghcr.io/owasp-dep-scan/dep-scan` ✓ | `depscan scan . --profile research --reports-dir reports` | JSON, VEX, HTML | Source, images, binaries |
| Dependency-Check | https://github.com/dependency-check/DependencyCheck | Apache-2.0 | v13.1.0 (2026-12) | `owasp/dependency-check` ✓ | `dependency-check.sh -s . -f SARIF -o out/` (NVD API key advised) (unv) | SARIF, JSON | Mainly Java/.NET |
| pip-audit | https://github.com/pypa/pip-audit | Apache-2.0 | v2.10.1 (2026-06) | pip | `pip-audit -r requirements.txt -f json -o r.json` (`--disable-pip --require-hashes` avoids resolution) | JSON, CycloneDX | Python |
| govulncheck | https://github.com/golang/vuln | BSD-3 | tag v1.11.0 | `go install golang.org/x/vuln/cmd/govulncheck@<ver>` | `govulncheck -format sarif ./...` | SARIF, JSON, OpenVEX | Go source and binaries |
| cargo-deny | https://github.com/EmbarkStudios/cargo-deny | Apache-2.0/MIT | 0.22.3 (2026-12) | cargo/binary | `cargo deny --format sarif check` | SARIF, JSON | Rust advisories, licences, bans |
| Retire.js | https://github.com/RetireJS/retire.js | Apache-2.0 | 6.1.3 (2026-12) | npm | `retire --path . --outputformat cyclonedx` (unv) | JSON, CycloneDX | Vendored JS |
| Dependency-Track (platform) | https://github.com/DependencyTrack/dependency-track | Apache-2.0 | 5.2.3 (2026-12) | `dependencytrack/apiserver` ✓ | REST API, SBOM upload | JSON | Continuous SBOM monitoring |

Update bots: [Dependabot core](https://github.com/dependabot/dependabot-core) (MIT) and [Renovate](https://github.com/renovatebot/renovate) 🟠 AGPL-3.0.

**Default:** Syft SBOM → OSV-Scanner (primary advisory match, includes `MAL-` records) with Grype as image/SBOM second opinion. Keep Trivy as an optional all-in-one, digest-pinned. Using two engines also limits the damage if one is compromised.

## 6. SBOM

| Tool | Repo | Licence / maintenance | Install / image | Command | Output / targets |
|---|---|---|---|---|---|
| **Syft** | https://github.com/anchore/syft | Apache-2.0, v1.58.0 (2026-12) | binary; `ghcr.io/anchore/syft` ✓ | `syft dir:. -o cyclonedx-json=sbom.cdx.json -o spdx-json=sbom.spdx.json` | CycloneDX, SPDX, JSON; dirs, images, archives |
| cdxgen | https://github.com/cdxgen/cdxgen | Apache-2.0, v13.12.0 (2026-12-24) | `npm i -g @cdxgen/cdxgen --ignore-scripts`; `ghcr.io/cdxgen/cdxgen` ✓ | `cdxgen -r . -o bom.json --no-install-deps` | CycloneDX, SPDX 3; deepest source resolution, CBOM, `evinse` evidence |
| Microsoft sbom-tool | https://github.com/microsoft/sbom-tool | MIT, v4.1.5 release (2025-12) | binary | `sbom-tool generate -b . -bc . -pn n -pv 1 -ps org` (unv) | SPDX |
| sbomqs (quality) | https://github.com/interlynk-io/sbomqs | Apache-2.0, v2.1.4 (2026-11) | `ghcr.io/interlynk-io/sbomqs` ✓ | `sbomqs score sbom.cdx.json` (`--json`, unv) | Score, NTIA/BSI compliance |
| cyclonedx-cli | https://github.com/CycloneDX/cyclonedx-cli | Apache-2.0, v0.33.1 (2026-07) | binary | `cyclonedx validate/merge/diff` | Utility |

**Default:** Syft, because it is static and does not run project code. Use cdxgen as an opt-in deep mode inside a sandbox, always with `--no-install-deps` on untrusted code (it had three high-severity advisories in Dec 2026).

## 7. License compliance

| Tool | Repo | Licence / maintenance | Command | Notes |
|---|---|---|---|---|
| **Grant** | https://github.com/anchore/grant | Apache-2.0, active | `grant check sbom.spdx.json` (`-o json`, unv) | Policy on top of Syft SBOMs; light |
| Trivy licence scanner | §5 | Apache-2.0 | `trivy fs --scanners license --format json .` (add `--license-full` for file text) | Good if Trivy already present |
| **ScanCode Toolkit** | https://github.com/aboutcode-org/scancode-toolkit | Apache-2.0 code, CC-BY-4.0 data; v33.0.0 (2026-12) | `scancode -clip --json-pp r.json .` (unv) | Deepest file-level detection; slow |
| ORT | https://github.com/oss-review-toolkit/ort | Apache-2.0; 102.0.0 (2026-12) | `ort analyze -i . -o out` → `scan` → `evaluate` → `report` (unv) | Full policy pipeline; heavy; `ghcr.io/oss-review-toolkit/ort` ✓; analyzer may invoke package managers |
| FOSSology | https://github.com/fossology/fossology | 🟡 GPL-2.0; 4.8.0 | Server | Not CLI-first |
| go-licenses | https://github.com/google/go-licenses | Apache-2.0; 2.0.1 | `go-licenses report ./...` | Go only |

LicenseFinder is **archived**. **Default:** Grant on the Syft SBOM; ScanCode as `--deep`.

## 8. Secret scanning

| Tool | Repo | Licence | Maintenance | Install / image | Headless command | Output | Targets |
|---|---|---|---|---|---|---|---|
| **Betterleaks** | https://github.com/betterleaks/betterleaks | MIT | v2.0.3 (2026-12-16) | brew, `pip install betterleaks-cli`; `ghcr.io/betterleaks/betterleaks:v2` ✓ | `betterleaks git . --redact -o r.json` (`fs`, `stdin --git-diff`; `--validate` opt-in) | **JSON/JSONL only** | git, fs, GitHub, GitLab, S3, containers, Hugging Face |
| Gitleaks | https://github.com/gitleaks/gitleaks | MIT | v8.30.1 (2026-03). **Feature complete; security fixes only** | `ghcr.io/gitleaks/gitleaks` ✓ | `gitleaks git . --redact -f sarif -r r.sarif` | SARIF, JSON, CSV | git, dir, stdin |
| **Kingfisher** | https://github.com/mongodb/kingfisher | Apache-2.0 | v2.25.0 (2026-12-22) | brew, `uv tool install kingfisher-bin`; `ghcr.io/mongodb/kingfisher` ✓ | `kingfisher scan . --no-validate --redact --no-update-check --format sarif --output r.sarif` | SARIF, JSON, HTML | git, dirs, archives, remote services; live validation and blast radius |
| TruffleHog | https://github.com/trufflesecurity/trufflehog | 🟠 AGPL-3.0 | v3.101.0 (2026-12-22) | `trufflesecurity/trufflehog` ✓ | `trufflehog git file://. --no-update --results=verified,unknown --json` (or `--sarif`) | JSONL, SARIF | Very broad sources; strongest verification |
| Titus | https://github.com/praetorian-inc/titus | Apache-2.0 | v1.3.1 (2026-12) | binary | not checked | JSON (unv) | Nosey Parker successor |
| detect-secrets | https://github.com/Yelp/detect-secrets | Apache-2.0 | v1.5.0 (2024-05), slow | pip | `detect-secrets scan` | JSON baseline | pre-commit baselining |

TruffleHog had a workflow-command injection advisory (Oct 2026) in `--github-actions` output. Nosey Parker is **archived**.

**Default:** Kingfisher (permissive, SARIF, offline or validating modes, active). Offer Betterleaks for Gitleaks-config compatibility with a Saber JSON adapter. **Verification sends found credentials to providers**, so keep it off by default and require explicit user approval. Detection quality was not benchmarked here.

## 9. IaC scanning

| Tool | Repo | Licence / maintenance | Install / image | Command | Output | Targets |
|---|---|---|---|---|---|---|
| **Checkov** | https://github.com/bridgecrewio/checkov | Apache-2.0, 3.4.16 (2026-12-23) | `pip install checkov`; `bridgecrew/checkov` ✓ | `checkov -d . -o sarif --output-file-path out/ --soft-fail --skip-download` | SARIF, JSON, CycloneDX, JUnit | Terraform and plan, CFN, K8s, Helm, Kustomize, Dockerfile, ARM, Bicep, CI configs |
| Trivy config | §5 | Apache-2.0 (absorbed tfsec) | §5 | `trivy config --format sarif -o r.sarif .` | SARIF, JSON | Terraform, CFN, K8s, Helm, Dockerfile |
| KICS | https://github.com/Checkmarx/kics | Apache-2.0, v2.2.3 (2026-12); **compromised 2026** | `checkmarx/kics` ✓ (pin digest) | `kics scan -p . --report-formats sarif,json -o out/` | SARIF, JSON, others | Widest format list |
| TFLint | https://github.com/terraform-linters/tflint | MPL-2.0 (some rule plugins BUSL, unv), v0.66.0 | `ghcr.io/terraform-linters/tflint` ✓ | `tflint --recursive --format=sarif` | SARIF, JSON | Terraform lint |
| KubeLinter | https://github.com/stackrox/kube-linter | Apache-2.0, v0.8.3 (2026-03) | `stackrox/kube-linter` ✓ | `kube-linter lint . --format sarif --output r.sarif` | SARIF, JSON | K8s, Helm |
| Kubescape | https://github.com/kubescape/kubescape | Apache-2.0, v4.0.23 (2026-12) | binary; `quay.io/kubescape/kubescape-cli` ✓ | `kubescape scan . --format sarif --output r.sarif` | SARIF, JSON | Manifests, Helm, live clusters |
| cfn-lint | https://github.com/aws-cloudformation/cfn-lint | MIT-0, v1.64.0 | pip | `cfn-lint -f sarif t.yaml` (unv) | SARIF, JSON | CloudFormation |
| Conftest | https://github.com/open-policy-agent/conftest | Apache-2.0, v0.71.1 | binary | `conftest test f -p policy/ -o sarif` | SARIF, JSON | Custom Rego policy |

Terrascan is **archived**. tfsec is superseded by Trivy. cfn_nag is stale (2022).

**Default:** Checkov for breadth and a single SARIF path. Conftest for user policy-as-code. Note that `--download-external-modules` fetches remote code, so keep it off.

## 10. Dockerfile lint

| Tool | Repo | Licence / maintenance | Image | Command | Output |
|---|---|---|---|---|---|
| **Hadolint** | https://github.com/hadolint/hadolint | 🟡 GPL-3.0, v2.17.0 (2026-12) | `ghcr.io/hadolint/hadolint` ✓ | `hadolint -f sarif Dockerfile` | SARIF, JSON |
| Dockle (built images) | https://github.com/goodwithtech/dockle | Apache-2.0, v0.4.15 (2025-01) | `goodwithtech/dockle` ✓ | `dockle -f sarif -o r.sarif image:tag` | SARIF, JSON |

**Default:** Hadolint plus Checkov's Dockerfile checks. Dockle is optional (slow release cadence). `dockerfilelint` is stale.

## 11. Container image scanning

| Tool | Licence / maintenance | Command | Notes |
|---|---|---|---|
| **Grype** + Syft | §5, §6 | `syft registry:IMG@sha256:… -o syft-json=s.json && grype sbom:s.json -o sarif --file r.sarif` | No Docker daemon needed |
| Trivy | §5 | `trivy image --image-src remote --scanners vuln,secret,misconfig --format sarif -o r.sarif IMG@sha256:…` | Broadest single pass |
| OSV-Scanner | §5 | `osv-scanner scan image IMG --format json` | Layer-aware |
| Clair | https://github.com/quay/clair, Apache-2.0, v4.9.0 (2025-12) | server | Registry-side |
| Docker Scout CLI | https://github.com/docker/scout-cli, 🔴 Docker Subscription terms | `docker scout cves IMG --format sarif` (unv) | Not open source |

**Default:** Syft + Grype. Trivy opt-in. Never mount the Docker socket into scanners; pull by digest or pass an OCI archive.

## 12. CI/CD pipeline scanning

| Tool | Repo | Licence / maintenance | Install / image | Command | Output | Platforms |
|---|---|---|---|---|---|---|
| **zizmor** | https://github.com/zizmorcore/zizmor | MIT, v1.33.1 (2026-11) | `uvx zizmor`, cargo; `ghcr.io/zizmorcore/zizmor` ✓ | `zizmor --offline --format=sarif . > r.sarif` (`--persona=auditor` for more) | SARIF, JSON | GitHub Actions, Dependabot config |
| **Poutine** | https://github.com/boostsecurityio/poutine | Apache-2.0, v1.1.7 (2026-12) | brew; `ghcr.io/boostsecurityio/poutine` ✓ | `poutine analyze_local . --format sarif` (`analyze_org` needs token) | SARIF, JSON | GitHub, GitLab and more |
| actionlint | https://github.com/rhysd/actionlint | MIT, v1.7.12 (2026-03) | `rhysd/actionlint` ✓ | `actionlint -format '{{json .}}'` | JSON (SARIF via template) | GitHub Actions correctness |
| pinact / frizbee | https://github.com/suzuki-shunsuke/pinact, https://github.com/stacklok/frizbee | MIT v5.0.2 / Apache-2.0 v0.1.12 | binary | `pinact run --check` (unv) | text | Pin actions to SHAs (remediation) |
| Octoscan | https://github.com/synacktiv/octoscan | 🟡 GPL-3.0, v0.1.7 | binary | `octoscan scan .github/workflows --format sarif` (unv) | SARIF, JSON | GitHub Actions |
| Gato-X | https://github.com/AdnaneKhan/gato-x | Apache-2.0, v1.4.0 (2026-04) | pip | offensive enumeration | JSON | Authorized testing only |
| Harden-Runner | https://github.com/step-security/harden-runner | Apache-2.0 action + hosted service, v2.24.1 | GitHub Action | runtime egress monitor | dashboard | Runtime; community tier had egress-bypass advisories in 2026 |

Original Gato is **archived**. Non-GitHub CI (Jenkins, Azure Pipelines) coverage is weak; Checkov and Poutine cover part of it.

**Default:** zizmor + Poutine, with actionlint for correctness and pinact for fixes. Scan Saber's own workflows with the same set.

## 13. Repo posture

| Tool | Repo | Licence / maintenance | Command | Output |
|---|---|---|---|---|
| **OpenSSF Scorecard** | https://github.com/ossf/scorecard | Apache-2.0, v5.7.0 (2026-11); `ghcr.io/ossf/scorecard` ✓ | `GITHUB_AUTH_TOKEN=… scorecard --repo=github.com/o/r --format=json` or `--local=. --format=json` | JSON; SARIF needs `ENABLE_SARIF=1` and a policy file; probe format available |
| Allstar | https://github.com/ossf/allstar | Apache-2.0, v4.7 | GitHub App, policy enforcement | issues |
| Criticality Score | https://github.com/ossf/criticality_score | Apache-2.0, release 2024 | dependency importance | CSV/JSON (unv) |

**Default:** Scorecard. `--local` runs only a subset of checks. Use a read-only token. Add a small native check set for branch protection and org settings on GitLab and others.

## 14. Malicious package detection

| Tool | Repo | Licence | Maintenance | Use | Output |
|---|---|---|---|---|---|
| **OSSF malicious-packages** (data) | https://github.com/ossf/malicious-packages | Apache-2.0 | updated daily | Known-bad feed; consumed through OSV (`MAL-` IDs) | OSV JSON |
| **GuardDog** | https://github.com/DataDog/guarddog | Apache-2.0 | v3.2.0 (2026-08) | `guarddog pypi verify requirements.txt --output-format sarif`; `guarddog npm scan pkg --output-format=json`; `ghcr.io/datadog/guarddog` ✓ | SARIF (verify), JSON |
| Supply-Chain Firewall | https://github.com/DataDog/supply-chain-firewall | Apache-2.0 | v4.2.2 (2026-12) | `scfw run -- npm install x` (install-time block) | log/text |
| Safe Chain | https://github.com/AikidoSec/safe-chain | 🟠 **AGPL-3.0 / commercial dual** | 1.5.32 (2026-12) | Install-time proxy; `--ci` shims | text |
| Socket CLI | https://github.com/SocketDev/socket-cli | MIT client, **proprietary service** | active | `socket scan create . --report` | API/JSON |
| OSSF package-analysis | https://github.com/ossf/package-analysis | Apache-2.0 | rel-39 | Dynamic sandbox; heavy infrastructure | JSON |
| Capslock | https://github.com/google/capslock | BSD-3 | v0.3.4 tag | Go capability diff | JSON |

GuardDog had high-severity bugs fixed in 2026 (path traversal to RCE, zip bomb, `GH_TOKEN` exfiltration via SSRF), so pin ≥3.2 and sandbox it without tokens.

**Default:** OSV-Scanner `MAL-` matching as the blocking signal; GuardDog heuristics on **new or changed** dependencies as advisory; SCFW as the optional install guard when the agent installs packages. Add a minimum-release-age rule.

## 15. Reachability analysis

| Option | Licence | Languages / maturity | Command | Caveat |
|---|---|---|---|---|
| **govulncheck** | BSD-3 | Go, mature, symbol level | `govulncheck -format openvex ./...` | Best in class for Go |
| OSV-Scanner call analysis | Apache-2.0 | Go (default), Rust | `osv-scanner scan source --call-analysis=all -r .` | **Rust analysis runs `build.rs`: arbitrary code execution** |
| dep-scan + [atom](https://github.com/AppThreat/atom) | MIT | Java, JS/TS, Python and others | `depscan scan . --profile research --reports-dir r/` then `depscan why <ID> r/` | v7.0.0 released the day before this research; validate accuracy |
| cdxgen `evinse` | Apache-2.0 | Several | `evinse -i bom.json -o bom.evinse.json -l go .` | Usage evidence, not full proof |
| Joern | Apache-2.0 | CPG queries | custom | Building block |

**Default:** govulncheck for Go; dep-scan research profile (sandboxed) for Java, JS and Python; LLM verification of the call path for high and critical findings. Never auto-suppress on "not reached": mark it lower priority and emit VEX with the evidence. No open-source option matching commercial reachability breadth was found.

## 16. AI/ML model file auditing

| Tool | Repo | Licence | Maintenance | Install / image | Command | Output | Formats |
|---|---|---|---|---|---|---|---|
| **ModelAudit** | https://github.com/promptfoo/modelaudit | MIT | v0.3.3 (2026-12-18); young | `pip install "modelaudit[all]"`; `ghcr.io/promptfoo/modelaudit` ✓ | `modelaudit scan models/ --format sarif --output r.sarif` | SARIF, JSON | Pickle, PyTorch, H5/Keras, ONNX, TF, safetensors and more |
| ModelScan | https://github.com/protectai/modelscan | Apache-2.0 | v0.8.8 (2026-02); **no commits since 2026-02-18** | `pip install modelscan` | `modelscan -p model -r json -o r.json` | JSON | Pickle, H5, SavedModel |
| picklescan | https://github.com/mmaitre314/picklescan | MIT | v1.0.5 (2026-07) | pip | `picklescan -p models/` (`-hf repo`) | **text + exit code; no JSON flag** | Pickle family |
| Fickling | https://github.com/trailofbits/fickling | 🟡 LGPL-3.0 | v0.1.13 (2026-11) | pip | `fickling --check-safety --json-output r.json model.pkl` | JSON | Pickle decompile and analysis; runtime guard |
| Model Provenance Kit | https://github.com/cisco-ai-defense/model-provenance-kit | Apache-2.0 | 1.2.0 (2026-11) | pip (unv) | not checked | unv | Model lineage |

Adjacent (agent and LLM supply chain, probably another slice): [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner), [mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner), [snyk/agent-scan](https://github.com/snyk/agent-scan), [garak](https://github.com/NVIDIA/garak). LLM Guard is archived.

**Default:** ModelAudit primary (active, SARIF), Fickling as second opinion on pickle. Blocklist scanners have been bypassed repeatedly, so a clean scan is not proof of safety: prefer safetensors, flag any pickle format as a policy finding, and never load a model to inspect it.

## 17. Pre-commit

| Tool | Repo | Licence / maintenance | Install | Command | Notes |
|---|---|---|---|---|---|
| **prek** | https://github.com/j178/prek | MIT, v0.6.2 (2026-12) | binary, npm, pip; `ghcr.io/j178/prek` ✓ | `prek run --all-files` | Single Rust binary, pre-commit-config compatible; pre-1.0 |
| pre-commit | https://github.com/pre-commit/pre-commit | MIT, v4.7.0 (2026-10) | `pip install pre-commit` | `pre-commit run --all-files` | Ecosystem standard |
| Lefthook | https://github.com/evilmartians/lefthook | MIT, v2.3.3 (2026-12) | binary | `lefthook run pre-commit` | Own config |

Output is text plus exit codes, so have hooks call `saber scan --staged`, which writes SARIF. MegaLinter 🟠 AGPL-3.0 is an aggregator alternative.

**Default:** emit a standard `.pre-commit-config.yaml` and run it with prek. Hooks: secrets (staged diff), Hadolint, zizmor, actionlint, fast Opengrep. Pin hook `rev` to commit SHAs. Hooks are bypassable, so repeat every check in CI.

## 18. Recommended default set

| Category | Default | Opt-in | Why |
|---|---|---|---|
| Threat model | grill-threat-model (adapted) | STRIDE GPT, pytm, Threagile | Evidence-based, resumable, agent-native |
| Requirements | ASVS 5.0 JSON, native generator | MASVS, Cornucopia | Machine-readable standard |
| SAST | Opengrep + permissive/own rules; Bandit, gosec | CodeQL (licence-gated), Psalm, SpotBugs | No rule-licence trap, SARIF |
| SCA | OSV-Scanner + Grype | Trivy, dep-scan | Apache-2.0, two independent engines |
| SBOM | Syft | cdxgen | Static, no code execution |
| Licences | Grant | ScanCode, ORT | Works from the same SBOM |
| Secrets | Kingfisher | Betterleaks, TruffleHog | Apache-2.0 and SARIF |
| IaC | Checkov + Conftest | Trivy config, Kubescape | Breadth |
| Dockerfile | Hadolint | Dockle | Standard |
| Images | Syft + Grype | Trivy | No daemon needed |
| CI/CD | zizmor + Poutine + actionlint | pinact, Octoscan | Complementary |
| Posture | Scorecard | Allstar | Standard |
| Malicious pkgs | OSV `MAL-` + GuardDog | SCFW | Known-bad plus heuristics |
| Reachability | govulncheck, dep-scan | evinse, Joern | Best open options |
| Models | ModelAudit + Fickling | ModelScan, picklescan | Active, SARIF |
| Hooks | prek | pre-commit, Lefthook | Fast single binary |

The default set is permissive-licensed except Hadolint (GPL-3.0, subprocess only), Fickling (LGPL-3.0) and Opengrep (LGPL-2.1).

## 19. Open items
1. Execute every command in a sandbox and capture exit-code semantics and sample output.
2. Verify all **(unv)** entries, especially the per-language SAST commands.
3. Benchmark the permissive SAST rule sets, the secret scanners and dep-scan reachability on a known corpus.
4. Legal review: GPL/LGPL redistribution in a Saber bundle, CC-BY-SA requirement catalogues, rule-pack licences.
5. Add a LICENSE to grill-me-threat-model.
6. Record digests for each default tool in a `tools.lock` and define the update cooldown.
