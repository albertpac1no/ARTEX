# Third-Party Notices

ARTEX itself is licensed under GNU AGPL-3.0 (see `LICENSE`). The files listed
below are imported from the Decepticon project and remain under their upstream
license, Apache License 2.0; they are not relicensed under AGPL-3.0.

## Decepticon

- **Project**: Decepticon
- **Upstream repository**: https://github.com/BitterSecurity/Decepticon
- **Upstream commit**: `06c5d4e7fa092cd016b7d34014f2a39f9ff17678`
- **Copyright**: Copyright 2025 BitterSecurity (Decepticon contributors)
- **License**: Apache License 2.0
- **License text**: `licenses/Apache-2.0.txt`
- **Manifest**: `skills/decepticon-provenance.yaml`
- **Attribution/NOTICE**: `NOTICE`

Upstream had no root `NOTICE` file; attribution is reproduced here from the
upstream repository metadata and `LICENSE` appendix (`Copyright [2025]
[BitterSecurity]`). The imported files are derivative adaptations for ARTEX:
frontmatter was replaced with ARTEX metadata, Decepticon-specific tool and
workspace-path references were rewritten to ARTEX terminology, and the
descriptions/instructions were lightly edited for ARTEX. Each file remains
available under Apache-2.0; the upstream source paths and SHA-256 hashes of
both the upstream sources and imported files are recorded in
`skills/decepticon-provenance.yaml`.

Upstream's own `THIRD_PARTY_LICENSES.md` also notes referenced (not vendored)
PayloadsAllTheThings material under MIT and other external references; those
references are not bundled as separate files by this import.

## Imported skills (all Apache-2.0)

| Imported skill | Upstream source path | License | Upstream commit |
| --- | --- | --- | --- |
| `skills/dc-seven-question-gate/SKILL.md` | `packages/decepticon/decepticon/skills/plugins/verifier/seven-question-gate/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-counterevidence/SKILL.md` | `docs/methodology-skills/counterevidence.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-severity-calibration/SKILL.md` | `docs/methodology-skills/severity_calibration.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-attack-chaining/SKILL.md` | `docs/methodology-skills/attack_chaining.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-fix-verification/SKILL.md` | `docs/methodology-skills/fix_verification.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-bounty-report/SKILL.md` | `packages/decepticon/decepticon/skills/plugins/verifier/bounty-report/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-verifier-playbook/SKILL.md` | `packages/decepticon/decepticon/skills/plugins/verifier/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-ssrf/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/ssrf/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-sqli/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/sqli/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-xss/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/xss/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-jwt/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/jwt/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-oauth/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/oauth/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-graphql/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/graphql/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-csrf/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/csrf/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-cors/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/cors/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-race-condition/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/race-condition/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-business-logic/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/business-logic/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-open-redirect/SKILL.md` | `packages/decepticon/decepticon/skills/standard/exploit/web/open-redirect/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-api-enumeration/SKILL.md` | `packages/decepticon/decepticon/skills/standard/recon/web-recon/api-enumeration/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-auth-mapping/SKILL.md` | `packages/decepticon/decepticon/skills/standard/recon/web-recon/auth-mapping/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-subdomain-takeover/SKILL.md` | `packages/decepticon/decepticon/skills/standard/recon/web-recon/subdomain-takeover/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-waf-detection/SKILL.md` | `packages/decepticon/decepticon/skills/standard/recon/web-recon/waf-detection/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-cloud-recon/SKILL.md` | `packages/decepticon/decepticon/skills/standard/recon/cloud-recon/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-aws-iam-enum/SKILL.md` | `packages/decepticon/decepticon/skills/standard/cloud/aws-iam-enum/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-aws-iam-passrole-chain/SKILL.md` | `packages/decepticon/decepticon/skills/standard/cloud/aws-iam-passrole-chain/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-imds-pivot/SKILL.md` | `packages/decepticon/decepticon/skills/standard/cloud/imds-pivot/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-s3-takeover/SKILL.md` | `packages/decepticon/decepticon/skills/standard/cloud/s3-takeover/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-prompt-injection/SKILL.md` | `packages/decepticon/decepticon/skills/standard/analyst/prompt-injection/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-trust-boundary/SKILL.md` | `packages/decepticon/decepticon/skills/standard/analyst/trust-boundary/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-system-prompt-leakage/SKILL.md` | `packages/decepticon/decepticon/skills/standard/analyst/system-prompt-leakage/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-agentic-exploit/SKILL.md` | `packages/decepticon/decepticon/skills/plugins/llm-redteam/t11-agentic-exploit/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |
| `skills/dc-rag-poisoning/SKILL.md` | `packages/decepticon/decepticon/skills/plugins/llm-redteam/t12-rag-poisoning/SKILL.md` | Apache-2.0 | `06c5d4e7fa09` |

All 32 imported skills are Apache-2.0. The Apache License 2.0 text is
provided in `licenses/Apache-2.0.txt`. Existing ARTEX skills retain their
own attribution notices inside each `SKILL.md` and are not modified by this
import.
