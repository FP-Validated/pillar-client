# Security audits

| Date | Auditor | Scope | Result | Report |
| --- | --- | --- | --- | --- |
| December 4, 2026 | [Guardian](https://guardian.security) | Pillar Client - LayerZero DVN (this repository) | Confidence Ranking **5 / 5**, Very High Confidence | [PDF](Four-Pillars-Pillar-Client-LayerZero-DVN-December-2026.pdf) |

## Guardian, December 2026

| | |
| --- | --- |
| Client | Four Pillars |
| Auditors | Minato7namikazi, Ali Shehab, Ferran Celades |
| Audit window | October 16 - December 4, 2026 |
| Final report | December 4, 2026 |
| Rounds | 2: Main Review, then Remediation Review |
| Scope | 145,649 source lines across 485 files of this repository |
| Main Review commit | `7812e5f16448` |
| Remediation Review commit | `36e1408b624f` |
| Latest commit reviewed | `f1d727de4e96fb9499b825780644ac8e275cfbac` |

### Confidence ranking

Guardian assigns a project-level Confidence Ranking from 1 (Very Low) to 5 (Very High). The ranking
combines finding severity, remediation outcome and the reviewer's assessment of latent risk.
Pillar Client received **5 / 5, Very High Confidence**. The scale and its definitions are on
page 4 of the report.

### Findings

| Severity | Total | Pending | Acknowledged | Partially resolved | Resolved |
| --- | ---: | ---: | ---: | ---: | ---: |
| Critical | 1 | 0 | 0 | 0 | 1 |
| High | 10 | 0 | 0 | 0 | 10 |
| Medium | 148 | 0 | 0 | 4 | 144 |
| Low | 119 | 0 | 3 | 3 | 113 |
| Informational | 41 | 0 | 0 | 3 | 38 |
| **All** | **319** | **0** | **3** | **10** | **306** |

The Main Review reported 297 findings and the Remediation Review 22 more. Fixes made in response are
listed in the [CHANGELOG](../CHANGELOG.md).

### The report file

| | |
| --- | --- |
| File | [`Four-Pillars-Pillar-Client-LayerZero-DVN-December-2026.pdf`](Four-Pillars-Pillar-Client-LayerZero-DVN-December-2026.pdf) |
| Pages | 602 |
| Size | 12,194,916 bytes |
| SHA-256 | `bd8e84353294620a822eb05b7509d96d48c4b32490ff73de083f95f598a07dd2` |

```bash
shasum -a 256 audits/Four-Pillars-Pillar-Client-LayerZero-DVN-December-2026.pdf
```

### What the report covers

The report covers the code at the commits listed above. It is not a guarantee of the absence of
defects, and later commits are not covered. The report's own disclaimer (page 601) applies.
