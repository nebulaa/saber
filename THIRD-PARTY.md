# Third-party tools

Saber does not include or modify these tools. `saber tools pull` downloads them from their publishers, at the versions pinned in `locks/`, and Saber runs them as separate processes. Their own licences apply.

| Tool | Licence | Used for |
|---|---|---|
| Opengrep | LGPL-2.1 | code |
| Bandit | Apache-2.0 | code |
| Kingfisher | Apache-2.0 | secrets |
| OSV-Scanner | Apache-2.0 | dependencies |
| Syft, Grype | Apache-2.0 | inventory and image vulnerabilities |
| Checkov | Apache-2.0 | infrastructure as code |
| Hadolint | GPL-3.0 | Dockerfiles |
| zizmor | MIT | CI workflows |
| OWASP Noir | MIT | endpoint discovery |
| ZAP | Apache-2.0 | web testing |
| Nuclei and nuclei-templates | MIT | web testing |
| Schemathesis | MIT | API testing |
| Prowler | Apache-2.0 | cloud accounts |
| Kubescape | Apache-2.0 | Kubernetes |
| ModelAudit | MIT | model files |
| SkillSpector | Apache-2.0 | agent skills and MCP |
| garak | Apache-2.0 | LLM endpoints |
| socat | GPL-2.0 | loopback relay on Docker Desktop |

The dashboard does include two fonts, unmodified, in `apps/dashboard/app/fonts/` with their licences: Inter and Geist Mono, both OFL-1.1.

Licence policy is applied by Saber to the Syft SBOM, not by running Grant. Offline, Grant reports the same licence strings Syft does — usually none, for a lockfile alone — and a `.grant.yaml` in the scanned tree can mark that run compliant.

Licences were read from each project's GitHub page on 2026-12-26, except socat, whose licence was not re-checked. Also not reviewed: the licences inside each container image, the Python packages installed for SkillSpector and garak (listed in `locks/ai.json`), the vulnerability databases, and the GitLab SAST rules (only the MIT-licensed set is used).
