# Saber research 03: Release / Deploy / Operate / Monitor

Research date: 2026-12-26. Nothing below was executed; flags come from upstream docs or source.

**Verification legend**
- Licence, archived flag, last push and latest release: GitHub API, 2026-12-26.
- Image tags: Docker Hub / ghcr / quay registry APIs where a tag is named.
- **[U]** = not verified (memory or inference). Test it before wiring it in.

## 0. Things that change the design

1. **Trivy was compromised in March 2026** (CVE-2026-33634, GHSA-69fq-xp46-6x23). Malicious binary 0.69.4, Docker images 0.69.5 and 0.69.6, and hijacked `trivy-action` / `setup-trivy` tags. Current is 0.77.0. Saber should pin **every** scanner image by digest, verify signatures where published, and never mount cloud credentials into an unpinned image. Some sources say `mirror.gcr.io` may still cache bad images. Trivy's default checks bundle comes from `mirror.gcr.io`.
2. **`slsa-verifier` and `slsa-github-generator` are archived.** Successors are `slsa-framework/verifier` (v0.1.4, same binary name, different CLI), `slsa-framework/actions`, and GitHub artifact attestations.
3. **kube-hunter is dead** (upstream says so; last release 2022). Do not ship it.
4. **Prowler emits SARIF only for its `iac` provider.** Cloud scans give OCSF / CSV / ASFF / HTML, so Saber's normaliser must ingest OCSF, not just SARIF.
5. **EPSS is on v5** (model v2026.06.15). Scores jumped at the switch; store `model_version` with each score.
6. **Polaris images moved** to `us-docker.pkg.dev/fairwinds-ops/oss/polaris` (no floating tags; `quay.io/fairwinds/polaris` deprecated).

## 1. Cloud posture (CSPM)

| Tool | Repo (github.com/) | Licence | Status | Official image | Output |
|---|---|---|---|---|---|
| **Prowler** | prowler-cloud/prowler | Apache-2.0 | Very active, 5.55.0 (2026-12-11) | `prowlercloud/prowler:5.55.0` | OCSF JSON, CSV, ASFF, HTML, SARIF (IaC only) |
| ScoutSuite | nccgroup/ScoutSuite | GPL-2.0 | **Stale**: release 5.14.0 (2024-05), push 2025-09 | none official (`rossja/ncc-scoutsuite`, last 2023-10) | JS/JSON report, sqlite |
| CloudSploit | aquasecurity/cloudsploit | GPL-3.0 | Pushed 2026-12; last release 2024-09 | none (build from Dockerfile) | JSON, JUnit, CSV |
| Steampipe + Powerpipe | turbot/steampipe, turbot/powerpipe | AGPL-3.0 (mods e.g. aws-compliance Apache-2.0) | Active (2.6.0 / 1.9.4) | `ghcr.io/turbot/powerpipe:latest`; Docker Hub `turbot/steampipe` stale (2024-03) | JSON, CSV, etc. |
| Cloud Custodian | cloud-custodian/cloud-custodian | Apache-2.0 | Active (0.9.53.0, 2026-10) | `cloudcustodian/c7n` (pin digest; newest version tag seen 0.9.52.0) | JSON per policy |
| azqr (Azure, reliability + some security) | Azure/azqr | MIT | Active v.4.4.0 | `ghcr.io/azure/azqr:v.4.4.0` | JSON, XLSX, CSV, SARIF |

```bash
# Prowler (entrypoint = prowler, runs as uid 1000; output dir must be writable)
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$PWD/out:/home/prowler/output" prowlercloud/prowler:5.55.0 \
  aws -M json-ocsf --output-directory /home/prowler/output -z -b [--compliance cis_7.0_aws] [--severity critical high] [--status FAIL]
prowler azure --az-cli-auth | --sp-env-auth | --managed-identity-auth   -M json-ocsf
prowler gcp --project-ids <id> -M json-ocsf
prowler kubernetes -M json-ocsf          # flags beyond -M [U]
# -z = --ignore-exit-code-3 (exit 3 otherwise means "findings")

scout aws --profile p --no-browser --report-dir out --result-format json      # results file is JS-wrapped JSON [U]
scout azure --cli --subscriptions <id> --no-browser --report-dir out
scout gcp --service-account key.json --all-projects --no-browser --report-dir out

./index.js --cloud aws --console=none --json=out.json        # CloudSploit; also --config, --compliance=pci|cis, --ignore-ok
powerpipe benchmark run aws_compliance.benchmark.cis_v300 --output json     # needs Steampipe service + plugin; benchmark id [U]
custodian run -s out/ policy.yml [--dryrun]                   # policies can remediate: lint/block actions
azqr scan --json           # or --sarif
```

**Read-only credentials**
- AWS: managed `SecurityAudit` + `job-function/ViewOnlyAccess`, plus Prowler's `permissions/prowler-additions-policy.json`. Use an assumed role or OIDC, not static keys. CFN/Terraform templates ship in `permissions/templates/`.
- Azure: `Reader` on subscriptions + Prowler custom role (`permissions/prowler-azure-custom-role.json`); Entra checks need Graph `Directory.Read.All`, `Policy.Read.All` (`Domain.Read.All` is narrower, fewer checks).
- GCP: `roles/viewer` + custom `ProwlerRole`; relevant APIs enabled.

## 2. CIEM and attack paths

| Tool | Repo | Licence | Status | Image | Output / role |
|---|---|---|---|---|---|
| **Cartography** | cartography-cncf/cartography | Apache-2.0 | Very active 0.146.0 | `ghcr.io/cartography-cncf/cartography:0.146.0` | Neo4j graph (AWS, Azure, GCP, K8s, identity providers, Trivy/Syft ingest) |
| **Prowler App Attack Paths** | prowler-cloud/prowler | Apache-2.0 | Active | `prowlercloud/prowler-api`, `-ui` | Cartography + Prowler findings in Neo4j/Neptune, openCypher; **AWS only** per docs; API and MCP tools |
| Cloudsplaining | salesforce/cloudsplaining | BSD-3 | 0.9.1 (2026-06) | none | JSON + HTML; AWS IAM least privilege |
| CloudFox | BishopFox/cloudfox | MIT | v2.0.5 (2026-05) | none found | text/CSV/loot files; offensive enumeration |
| IAMSpy | ReversecLabs/IAMSpy | Apache-2.0 | pushed 2026-06 | [U] | IAM permission solver |
| PMapper | nccgroup/PMapper | AGPL-3.0 | **Dead** (release 2022, last commit 2022-02) | none official | skip |
| BloodHound CE + AzureHound | SpecterOps/BloodHound, /AzureHound | Apache-2.0 / GPL-3.0 | Active | [U] | Entra ID / Azure / AD attack paths |
| iamlive | iann0036/iamlive | MIT | pushed 2026-04 | [U] | generates least-privilege policy from observed calls |

```bash
cartography --neo4j-uri bolt://neo4j:7687 --neo4j-user neo4j --neo4j-password-env-var NEO4J_PW \
  --selected-modules aws,kubernetes,trivy --trivy-results-dir ./trivy     # --k8s-kubeconfig, --azure-sync-all-subscriptions, --syft-source also exist
cloudsplaining download --profile p                      # needs iam:GetAccountAuthorizationDetails (in SecurityAudit)
cloudsplaining scan --input-file p.json --output out/    # out/*-results.json
cloudfox aws --profile p all-checks --outdir out         # SecurityAudit + misc/aws/cloudfox-policy.json
```
Cartography needs Neo4j (`neo4j:5-community`, GPLv3). Saber queries it with Cypher over bolt and emits its own JSON. The upstream quick start sets `NEO4J_AUTH=none`; do not copy that. The graph is a sensitive map of the estate: authenticate and bind to localhost.

## 3. Kubernetes (KSPM)

| Tool | Repo | Licence | Status | Image | Output |
|---|---|---|---|---|---|
| **Kubescape** | kubescape/kubescape | Apache-2.0 | CNCF incubating, v4.0.23 (2026-12-17) | `quay.io/kubescape/kubescape-cli:v4.0.23` | JSON, SARIF, JUnit, HTML, PDF, CSV |
| **Trivy k8s** | aquasecurity/trivy | Apache-2.0 | 0.77.0; `k8s` subcommand still **experimental** | `aquasec/trivy:0.77.0`, `ghcr.io/aquasecurity/trivy:0.77.0` | table, JSON, CycloneDX (KBOM) |
| Trivy Operator | aquasecurity/trivy-operator | Apache-2.0 | v0.37.0 | Helm | CRD reports |
| **kube-bench** | aquasecurity/kube-bench | Apache-2.0 | v0.17.0 (2026-11) | `aquasec/kube-bench:v0.17.0` | JSON, JUnit, ASFF |
| Polaris | FairwindsOps/polaris | Apache-2.0 | v10.2.9 | `us-docker.pkg.dev/fairwinds-ops/oss/polaris:v10.2.9` | JSON, YAML, score |
| Kyverno / Gatekeeper (admission) | kyverno/kyverno, open-policy-agent/gatekeeper | Apache-2.0 | v1.20.0 / v3.24.0 | Helm | PolicyReports / constraint status |
| kube-hunter | aquasecurity/kube-hunter | Apache-2.0 | **Unmaintained** | n/a | do not use |

```bash
kubescape scan framework nsa --format json --output r.json          # also mitre, cis-*; `kubescape list frameworks`
kubescape scan --format sarif --output r.sarif --compliance-threshold 80
trivy k8s --report all --format json --output k.json [context]
trivy k8s --disable-node-collector --skip-images --report all --format json --output k.json
kube-bench run --json --outputfile kb.json                          # `run` subcommand [U]; --benchmark eks-*/gke-*/k3s-*
docker run --pid=host -v /etc:/etc:ro -v /var:/var:ro aquasec/kube-bench:v0.17.0 --json
polaris audit --format json --output-file p.json [--audit-path ./manifests] [--only-show-failed-tests] \
  [--set-exit-code-on-danger] [--set-exit-code-below-score 80]
```

**RBAC.** Trivy read-only: `list` on all resources in core, apps, batch, networking.k8s.io, rbac.authorization.k8s.io. Its node-collector (on by default) also needs `create/delete` Jobs, `create` namespaces and `nodes/proxy`: **not read-only**, so disable it by default. `list` on core includes Secrets; treat the kubeconfig as sensitive. kube-bench is a privileged-ish Job with host mounts; on EKS/GKE/AKS it cannot check the control plane. Kubescape and Polaris work with a `view`-style ClusterRole [U: exact rules].

## 4. Release: SBOM, scanning, signing, provenance

| Tool | Repo | Licence | Status | Image | Output |
|---|---|---|---|---|---|
| **Syft** | anchore/syft | Apache-2.0 | v1.58.0 | `anchore/syft:v1.58.0` | CycloneDX, SPDX, syft-json |
| **Grype** | anchore/grype | Apache-2.0 | v0.124.0; EPSS, KEV, risk score, OpenVEX | `anchore/grype:v0.124.0` | JSON, SARIF, CycloneDX |
| **Cosign** | sigstore/cosign | Apache-2.0 | v3.1.7 | `ghcr.io/sigstore/cosign/cosign:v3.1.7` | JSON (verify default) |
| Witness | in-toto/witness | Apache-2.0 | v0.12.0 | `ghcr.io/in-toto/witness:0.12.0` | in-toto/DSSE |
| SLSA verifier (new) | slsa-framework/verifier | Apache-2.0 | v0.1.4, young | [U] | PASS/FAIL text, can emit VSA; exit 0/1/2 |
| SLSA actions / attester | slsa-framework/actions, /attester | Apache-2.0 | active | n/a | provenance |
| OSV-Scanner | google/osv-scanner | Apache-2.0 | v2.8.1 | `ghcr.io/google/osv-scanner:v2.8.1` | JSON, SARIF, CycloneDX/SPDX |
| vexctl | openvex/vexctl | Apache-2.0 | v0.4.4 | `ghcr.io/openvex/vexctl:v0.4.4` | OpenVEX |

```bash
syft <image> -o cyclonedx-json=sbom.cdx.json
grype sbom:sbom.cdx.json -o json --file grype.json [--vex vex.json] [--fail-on high] [--by-cve] [--only-fixed]
trivy image --format sarif --output t.sarif [--vex file] [--exit-code 1] <image@digest>     # --vex is experimental
osv-scanner scan image --format json <image>
osv-scanner scan source -r --format sarif <dir>

cosign sign --yes <repo@sha256:...>                                   # keyless; or --key awskms://|gcpkms://|azurekms://|k8s://
cosign attest --yes --type cyclonedx --predicate sbom.cdx.json <repo@sha256:...>
cosign verify --certificate-identity <id> --certificate-oidc-issuer <issuer> --output json <image>
cosign verify-attestation --type slsaprovenance1 --certificate-identity <id> --certificate-oidc-issuer <issuer> <image>
slsa-verifier build --require-signatures --signer <spec> --level 3 provenance.sigstore.json
gh attestation verify oci://<image> --owner <org> --format json       # [U] flags
vexctl create --product <purl> --vuln <CVE> --status not_affected --justification <j>      # [U] flags after --product
```
- Credentials: registry pull for scanning; registry push + CI OIDC token or KMS sign permission for signing.
- **Public Sigstore keyless signing publishes the signer identity (email or workflow URL) to the public Rekor log.** Saber should warn, and offer KMS keys or private Sigstore for private repos.
- New SLSA verifier: signatures are **not required by default**. Always pass `--require-signatures --signer`.
- Deploy gate: Kyverno image verification or sigstore/policy-controller.
- SLSA spec current version is 1.2.

## 5. Runtime (CWPP / detection)

| Tool | Repo | Licence | Status | Image | Output |
|---|---|---|---|---|---|
| **Falco** (+ Falcosidekick) | falcosecurity/falco | Apache-2.0 | CNCF graduated; 0.45.2 / 2.35.1 | `falcosecurity/falco:0.45.2`, `falcosecurity/falcosidekick` | JSON lines, HTTP, file, gRPC [U] |
| Tetragon | cilium/tetragon | Apache-2.0 | v1.8.0 | `quay.io/cilium/tetragon:v1.8.0` | JSON events; can enforce (kill/override) |
| Tracee | aquasecurity/tracee | Apache-2.0 | Repo active; last release v0.24.1 (2025-11) | `aquasec/tracee:0.24.1` | JSON lines |

```bash
docker run --rm --privileged -v /sys/kernel/tracing:/sys/kernel/tracing:ro -v /var/run/docker.sock:/host/var/run/docker.sock \
  -v /proc:/host/proc:ro -v /etc:/host/etc:ro falcosecurity/falco:0.45.2 falco -o json_output=true
docker run -d --name tetragon --pid=host --cgroupns=host --privileged \
  -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf quay.io/cilium/tetragon:v1.8.0
docker exec tetragon tetra getevents -o json          # -o compact is documented; json value [U]
tracee --output json                                   # v0.24.1; main branch docs use --output destinations.<name>.format=json
```
All need host kernel access (privileged or CAP_SYS_ADMIN/BPF-class caps), so this is a deployed agent, not a one-shot scan. A CLI agent's job: install via Helm, manage rules, query the event sink. eBPF under WSL2 is unreliable [U].

## 6. Vulnerability aggregation

| Tool | Repo | Licence | Status | Image | Notes |
|---|---|---|---|---|---|
| **DefectDojo** | DefectDojo/django-DefectDojo | BSD-3 (Pro is paid) | 3.6.201 (2026-12-24) | `defectdojo/defectdojo-django:3.6.201`; run via repo compose | Parsers, dedup, reimport, REST; finding model has EPSS, KEV, ransomware fields |
| **Dependency-Track** | DependencyTrack/dependency-track | Apache-2.0 | 5.2.3 (2026-12-09) | `dependencytrack/apiserver` (+ frontend) | SBOM-centric; mirrors EPSS and KEV; VEX |
| Faraday | infobyte/faraday | GPL-3.0 | v5.26.1 | `faradaysec/faraday:5.26.1` | pentest-oriented; `faraday-cli tool report <file>` |

```bash
curl -X POST "$DD/api/v2/reimport-scan/" -H "Authorization: Token $DD_TOKEN" \
  -F scan_type="Prowler Scan" -F file=@out.ocsf.json -F product_name=P -F engagement_name=E -F auto_create_context=true   # endpoint/fields [U]
```
Parser `scan_type` names read from source: `Prowler Scan` (parser reads OCSF fields), `SARIF`, `Trivy Scan`, `Trivy Operator Scan`, `Anchore Grype`, `Kubescape JSON Importer`, `kube-bench Scan`, `Polaris Scan`, `Falco Scan`, `Cloudsploit Scan`, `Cloudsplaining Scan`, `CycloneDX Scan`, `OpenVEX Scan`, `OSV Scan`, plus Scout Suite. Parser existence does not prove it matches current tool versions: contract-test each.

## 7. Prioritisation data (all free, no key)

| Source | Access | Format | Notes |
|---|---|---|---|
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (mirror cisagov/kev-data) | JSON | catalog 2026.12.23, 1867 entries; fields include `knownRansomwareCampaignUse`, `dueDate`, `forensicTriage` |
| EPSS | bulk `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (302 to dated file); API `https://api.first.org/data/v1/epss?cve=CVE-...` | CSV / JSON | v5; header line carries `model_version` |
| OSV | `POST https://api.osv.dev/v1/query` or `/v1/querybatch` [U: batch]; bulk dumps [U] | OSV JSON | queries disclose your package list; use offline DBs for private mode |

Suggested score (design proposal): KEV first, then internet exposure + graph path to sensitive asset, then EPSS percentile/probability, then CVSS; suppress with VEX `not_affected`. Do not multiply EPSS by CVSS.

## 8. Schemas

| Schema | Version | Use in Saber |
|---|---|---|
| SARIF (OASIS) | 2.1.0 (2.2 in progress [U]) | code / IaC / image findings, GitHub code scanning |
| OCSF | 1.10 (2026-11) | cloud and runtime findings. Prowler's docs say its OCSF output is v1.1.0: handle version skew |
| CycloneDX (incl. VEX) | spec repo release 1.7.2 (2026-09) | SBOM, KBOM, VEX |
| OpenVEX | spec v0.2.0 | Grype / Trivy / vexctl suppression |
| SPDX, CSAF | [U] versions | interchange only |
| OSV schema | current | advisories |

Recommendation: internal model aligned to OCSF finding classes (Vulnerability, Compliance, Detection), with asset IDs as ARN / resource ID / purl / image digest. Import SARIF and native JSON; export SARIF, OCSF and CycloneDX VEX. Cross-tool dedup is Saber's own work.

## 9. Feature parity with Aikido and Wiz

Vendor features from their public sites and third-party summaries (marketing claims, not tested). Wiz has been part of Google since March 2026 and sells Wiz Cloud, Wiz Code and Wiz Defend.

| Capability | Aikido | Wiz | Open source | Honest gap |
|---|---|---|---|---|
| CSPM + compliance | yes | yes | Prowler (main), Powerpipe, CloudSploit | Small. No auto-sync to Vanta/Drata |
| Cloud asset search | yes | yes | Cartography, Steampipe | Cypher/SQL; agent can do natural language |
| CIEM | limited [U] | yes | Cloudsplaining, Cartography, CloudFox | **Large**: no effective-permission engine across SCPs/boundaries/clouds, little usage-based right-sizing |
| Attack paths | yes (claimed) | yes (Security Graph) | Prowler Attack Paths, Cartography, BloodHound | **Large**: AWS strongest; code-to-cloud correlation is ours to build |
| Agentless VM scanning | yes | yes | `trivy vm` on AMI/EBS [U, experimental]; Cartography ingest | **Large**: no snapshot orchestration, weak Azure/GCP |
| KSPM | yes | yes | Kubescape, Trivy, kube-bench, Polaris | Small |
| Containers, SBOM, SCA | yes | yes | Trivy, Syft/Grype, OSV-Scanner | Reachability analysis is weak in OSS |
| Signing / provenance / admission | [U] | [U] | Cosign, SLSA tooling, Kyverno | Good coverage |
| DSPM | [U] | yes | Prowler has limited checks [U] | **Very large**: no mature OSS data discovery/classification for cloud stores |
| AI-SPM | [U] | yes | Cartography `aibom`, AI provider modules [U] | Large |
| Runtime detection (CDR) | partial | Wiz Defend + sensor | Falco, Tetragon, Tracee | Events yes; managed rules, correlation, cloud-log detection, response playbooks no |
| In-app firewall (RASP) | Zen | no [U] | AikidoSec/firewall-node, -python (source public, licence needs checking); Coraza, CrowdSec are WAF/IPS, not RASP | Medium/large |
| Vuln aggregation, triage, ticketing | yes | yes (UVM) | DefectDojo, Dependency-Track | No unified graph or UX; AI triage is our layer |
| AutoFix PRs | yes | yes (agents) | `kubescape fix`, agent-written PRs | Saber's LLM can do this; needs validation loop |
| DAST / AI pentest / SAST / secrets / IaC | yes | Wiz Code, ASM | other research slices | not covered here |

Also not replaceable: vendor threat-intel research, curated cross-signal risk rules, support and attestations.

## 10. Recommended default set

**Default (agentless, one-shot, read-only):**
1. Prowler (AWS/Azure/GCP/K8s CSPM and compliance)
2. Kubescape (KSPM); kube-bench opt-in for node CIS
3. Trivy (images, k8s workloads with node-collector off), digest-pinned
4. Syft + Grype (SBOM and vuln with EPSS/KEV/VEX)
5. Cosign (sign, attest, verify)
6. Cloudsplaining (AWS CIEM lite)
7. Built-in KEV + EPSS + OSV enrichment, cached offline
8. Saber's own lightweight SQLite finding store with SARIF/OCSF/VEX export (design proposal; avoids forcing a server on a CLI user)

**Optional server profiles:** `graph` (Cartography + Neo4j, or Prowler App), `aggregate` (DefectDojo; Dependency-Track if SBOM-heavy), `runtime` (Falco + Falcosidekick; Tetragon when enforcement is wanted), `admission` (Kyverno).

**Exclude:** kube-hunter, PMapper, ScoutSuite (stale; offer only as plugin), archived slsa-verifier/generator, openclarity (archived).

**Implementation rules**
- Run tools as subprocesses or containers. This keeps GPL/AGPL tools (ScoutSuite, CloudSploit, Faraday, Powerpipe, Steampipe) at arm's length; get legal advice before bundling or hosting them.
- Short-lived credentials, read-only roles; a separate, explicit role for anything that writes (signing, node-collector, Custodian actions, Tetragon enforcement).
- Scan output is untrusted input to the agent (resource names and tags can carry prompt injection).
- Scan output is sensitive; keep local by default. Disable telemetry / vendor upload (`--disable-telemetry` for Trivy; never pass `--push-to-cloud` to Prowler). Check Kubescape's submit behaviour [U].
- Keep a fixture per tool version and contract-test parsers.

## 11. Open items to verify before build
- Real runs of every command above, especially `[U]` ones and exit codes.
- Image digests and signature verification method per tool.
- `trivy vm` current status; compliance IDs for `trivy k8s --compliance`.
- Prowler Attack Paths: whether Azure/GCP were added; whether it can be driven without the full App stack.
- Whether open-source DefectDojo auto-populates its EPSS/KEV fields.
- AikidoSec firewall and safe-chain licence texts.

## Sources
GitHub repos and their docs listed above; GHSA-69fq-xp46-6x23; https://docs.prowler.com ; https://slsa.dev/spec/ ; https://www.aikido.dev ; https://www.wiz.io ; CISA KEV, FIRST EPSS, api.osv.dev (queried live).
