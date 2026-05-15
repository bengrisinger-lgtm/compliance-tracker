# Compliance Tracking — SOC 2, GLBA, HIPAA

**Purpose.** Cross-repo register tracking every compliance gap, control, and
remediation across the SymlaVault platform. Pre-audit working document.
The canonical assessment lives in `symlfy-baas/SECURITY-WHITEPAPER.md`
§27; this file is the operational tracker that links assessment claims
to specific code, tests, BACKLOG items, and evidence artifacts.

**Audience.** Ben + AI assistant + (eventually) third-party auditor.

**Convention.** Each row gets a stable ID (`COMP-###`) usable in commit
messages and BACKLOG cross-references. Status enum:
- `MET` — control implemented + evidence available
- `MET-NO-EVIDENCE` — control implemented but audit artifacts not yet
  produced
- `PARTIAL` — partially implemented or implemented for some scope
- `QUEUED` — explicit BACKLOG item exists with target date
- `GAP` — known omission, no remediation queued yet
- `N/A` — control doesn't apply to platform model

**Source for inbound gap items.**
- `symlfy-baas/SECURITY-WHITEPAPER.md` §27 (Compliance Assessment) —
  authoritative compliance posture per platform-internal review
- Third-party AI compliance reviews (e.g., Google AI Mode analysis
  2026-05-13) — useful for surfacing blind spots; each item
  fact-checked against actual code before promoting to a `COMP-###`
- Future: third-party auditor reports

---

## Quick status (as of 2026-05-13)

| Framework | Technical controls | Documentation | Process / evidence | Audit-ready |
|---|---|---|---|---|
| SOC 2 Type II | Strong | Partial | Gaps | Not yet — formal audit not initiated |
| GLBA Safeguards Rule | Strong | Partial | Gaps | Not yet — no formal program designation |
| HIPAA Security Rule | Strong (technical) | Gaps | Gaps | Not yet — no BAA template |

**Single biggest pre-audit blocker:** formal policy documentation +
risk assessment + designated security officer. None of the gaps in this
register are platform-rebuild scope; they are documentation + process +
specific incremental controls.

**Single biggest architectural call still open:** programmatic
enforcement that healthcare-flagged tenants sit on Business+ tier (dedicated
DB) — see `COMP-007`.

---

## SOC 2 Type II — Trust Services Criteria

### Common Criteria (CC1–CC9)

| ID | Section | Control | Current state | Status | Evidence / next |
|---|---|---|---|---|---|
| **COMP-001** | CC6.1 — logical access | Encryption at rest (AES-256-GCM via GCP CMEK on Cloud SQL + GCS) | Implemented per whitepaper §7.2 | `MET` | Terraform configs (`infra/database.tf`, `infra/storage.tf`); GCP Cloud KMS console screenshots |
| **COMP-002** | CC6.1 — logical access | Encryption in transit (TLS 1.2+ via MODERN SSL profile) | Implemented per whitepaper §1.4 | `MET` | Terraform `infra/load-balancer.tf` SSL policy resource |
| **COMP-003** | CC6.1 — logical access | MFA enforcement (TOTP via auth-service) | Implemented per whitepaper §3.4 | `MET` | `auth-service/routes/mfa.js` + unit tests |
| **COMP-004** | CC6.1 — logical access | Identity headers HMAC-signed across services | Implemented + 7-field payload locked 2026-05-10 | `MET` | `api-gateway/index.js` proxy hook + 7 verifier services; `gateway.test.js` HMAC payload assertions |
| **COMP-005** | CC6.2 — least privilege | Service-to-service auth via GCP identity tokens; runtime role NOBYPASSRLS | Implemented per whitepaper §6.5 + §24 | `MET` | Terraform service-account config; runtime pool tripwire (`shared/db-pools.cjs`) |
| **COMP-006** | CC6.3 — data isolation | FORCE RLS on 20 tenant-scoped tables; `tenant_id` + `project_id` dual-scope | Implemented per whitepaper §24 | `MET` | `secureTables()` scanner in console-service migrate; FORCE-RLS contract test in console-service test suite |
| **COMP-007** | CC6.3 + HIPAA §164.312(a)(2)(iv) | **Healthcare-flagged tenants programmatically forced to Business+ tier (dedicated DB)** | Tier matrix supports shared (Starter-Pro+) and dedicated (Business+) DB, but no flag prevents downgrade for HIPAA tenants | `GAP` | **Open architectural call.** Add `tenants.compliance_flags` (jsonb) with `hipaa: true`; signup form gates tier selection; downgrade flow refuses if flag set. See "Open architectural calls" §1 below. |
| **COMP-008** | CC6.6 — boundary protection | Cloud Armor WAF with deny-by-default + OWASP rule set | Implemented per whitepaper §2 | `MET` | Terraform `unified-security-policy` resource; log queries showing WAF decisions |
| **COMP-009** | CC6.7 — data classification | Document-level classification (regulated industries vertical) | Partial — no per-document classification tags today | `PARTIAL` | Tenant operates within their own scope; cross-tenant classification not yet abstracted. Document as platform-as-substrate posture. |
| **COMP-010** | CC7.1 — security event monitoring | Structured Pino logging + Cloud Logging + audit_vault GCS lock | Implemented per whitepaper §12 | `MET` | log-based metrics; GCS bucket `is_locked=True` confirmation |
| **COMP-011** | CC7.2 — security event detection | Brute-force detection + threshold alerts | Implemented per whitepaper §3.6 | `MET-NO-EVIDENCE` | Cloud Monitoring alert policies exist; auditor will want SOP for response. **Action: write the SOP.** |
| **COMP-012** | CC7.3 — incident response | INCIDENT-RESPONSE-PLAN.md + kill-switch documented | Implemented per whitepaper §16 | `MET` | `INCIDENT-RESPONSE-PLAN.md` at repo root; formal policy at `docs/policies/INCIDENT-RESPONSE-POLICY.md` |
| **COMP-013** | CC8.1 — change management — graduated rollout | **Canary deploys with auto-rollback for security-boundary services** | Currently all-at-once; today's incident exposed the gap | `QUEUED` | **`POST-066` in BACKLOG (logged 2026-05-13). Phase 1: api-gateway + auth-service. ~10 focused hours.** |
| **COMP-014** | CC8.1 — change management — ticket linkage | Every production deploy traces back to a code review approval + automated test execution | Partial — deploys go through `deploy.ps1` directly from Ben's box; no PR-based gate; CI currently broken (separate issue) | `PARTIAL` | **Action.** Document the actual change-management process (which today is "Ben writes code, runs tests, deploys"); pair with `COMP-013` canary rollout for the operational control side. Solo-founder context matters here. |
| **COMP-015** | CC8.1 — change management — secret rotation traceability | 90-day auto-rotation via Cloud Run job (per whitepaper §17) — needs each rotation event linked to an immutable audit log entry | Implemented (rotation), audit linkage not verified | `PARTIAL` | **Action.** Add audit-log emit in secret-rotation service; verify `audit_vault` entry created per rotation. |
| **COMP-016** | CC9.1 — risk mitigation | Formal risk assessment matrix | No formal document today | `GAP` | **Action.** Draft `docs/policies/RISK-ASSESSMENT.md` mapping each TSC criterion → threat → control → evidence. |
| **COMP-051** | CC6.2 + CC6.6 — service registration privilege gating | `POST /auth/services` accepts `block_internal`, `is_core`, `requires_ai_tier`, `requires_webhooks_for_path`, `require_session` from the request body and stores verbatim — no context-based override forces safe defaults for tenant-context (`X-Registration-Token`) registrations | Confirmed 2026-05-13 by code audit of [auth-service/routes/services.js:399-575](symlfy-baas/syml-platform/services/auth-service/routes/services.js#L399-L575). The destructure + INSERT path runs identically for platform-context (`X-Internal-Key`) and tenant-context (`X-Registration-Token`) callers. Default is `block_internal: true` (safe) so misuse requires deliberate weakening. Impact is tenant-self-foot-gun (tenant weakens their own spoke service's posture), not a platform-bypass — `service_name` uniqueness constraint plus per-token tenant scoping prevent tenants from modifying platform-owned service rows. But this is exactly the "fail-closed at registration time" pattern `feedback_unsafe_patterns_must_fail_closed.md` requires. | `GAP` | **Fix shape**: in `requireInternalKey` → token-context branch (or in a new middleware applied after), strip / override any body field that elevates the service's privileges. **Tenant tokens may set**: `service_name`, `url`, `path_prefix`, `strip_prefix`, `webhooks[]`. **Tenant tokens may NOT set** (force defaults): `block_internal=true`, `is_core=false`, `requires_ai_tier=false`, `requires_webhooks_for_path=null`, `require_session=true`. Server-side enforcement, mechanical. Add gateway-test source-grep regression guards forbidding re-introduction of tenant-context-elevatable flags. ~2-3 hours including tests. Tracked as `POST-067` in BACKLOG. |
| **COMP-052** | CC6.6 — boundary protection (registry path collision) | `service_registry` `service_name` is unique-constrained but `path_prefix` is NOT — a tenant could register a service with `path_prefix` shadowing a platform path. Gateway's longest-prefix matcher would route to whichever prefix is longer. | Surfaced 2026-05-13 during `COMP-051` audit. **Not yet verified end-to-end** whether a tenant-supplied prefix can actually displace a platform prefix in production — depends on (a) length comparison wins, (b) whether the platform's prefix is a strict prefix of the tenant's, (c) gateway cache refresh ordering. Worth a controlled experiment in a non-prod environment before assuming exploitability. | `GAP` | **Fix shape**: (a) verify exploitability with a synthetic tenant-context test against staging; (b) add a reserved-prefix deny-list rejected at tenant-context registration time. Reserved list draft: `/auth/*`, `/api/v1/auth/*`, `/api/v1/console/*`, `/api/v1/sign/*`, `/api/v1/docs/*`, `/api/v1/integrations/*`, `/api/v1/automations/*`, `/webhooks/*`, `/internal/*`, `/health`. Pairs with `COMP-051` — same registration code path, same fix vector. Tracked as `POST-067` in BACKLOG (bundled). ~half-day total including the deny-list test + reserved-prefix unit tests. |

### Availability (A1)

| ID | Section | Control | Current state | Status | Evidence / next |
|---|---|---|---|---|---|
| **COMP-017** | A1.1 — capacity | Cloud Run auto-scaling 0→N + Cloud SQL HA | Auto-scaling implemented; HA not yet | `PARTIAL` | Cloud SQL HA decision logged in `memory/project_database_failover_decision.md`; recommended cost 2x, decision pending. |
| **COMP-018** | A1.2 — availability monitoring | Uptime checks + alert policies via Terraform | Implemented per whitepaper §27.5 | `MET-NO-EVIDENCE` | Terraform `infra/monitoring.tf`; auditor will want incident history. |
| **COMP-019** | A1.3 — disaster recovery | Disaster Recovery Plan + Business Continuity Plan | Documented per whitepaper §27 (Resolved v1.9) | `MET` | `docs/policies/DISASTER-RECOVERY-PLAN.md`, `docs/policies/BUSINESS-CONTINUITY-PLAN.md`. |

### Confidentiality (C1)

| ID | Section | Control | Current state | Status | Evidence / next |
|---|---|---|---|---|---|
| **COMP-020** | C1.1 — confidentiality controls | Tenant isolation + signed URLs + encryption + audit | Implemented per whitepaper §7, §9, §24 | `MET` | Cross-referenced controls already implemented; consolidated under existing COMP-001/004/006. |

---

## GLBA — Safeguards Rule (16 CFR Part 314)

| ID | Section | Control | Current state | Status | Evidence / next |
|---|---|---|---|---|---|
| **COMP-021** | §314.4(a) — qualified individual | Designated security officer | No formal designation today | `GAP` | **Action.** Ben designates self in writing; documented in `docs/policies/INFORMATION-SECURITY-POLICY.md`. Update when team grows. |
| **COMP-022** | §314.4(b) — risk assessment | Formal annual risk assessment | No document today | `GAP` | Pair with `COMP-016`. |
| **COMP-023** | §314.4(c)(1) — access controls | Implemented per `COMP-001` through `COMP-007` | Implemented | `MET` | Cross-ref. |
| **COMP-024** | §314.4(c)(2) — MFA on NPI access | MFA enforced platform-wide | Implemented per `COMP-003` | `MET` | Cross-ref. |
| **COMP-025** | §314.4(c)(5) — encryption of NPI | At-rest + in-transit | Implemented per `COMP-001` + `COMP-002` | `MET` | Cross-ref. |
| **COMP-026** | §314.4(c)(6) — secure development | Secure SDLC documentation | Implicit in platform; not formalized | `PARTIAL` | **Action.** Document the SDLC in `docs/policies/INFORMATION-SECURITY-POLICY.md`; reference RECURRING-BUG-CLASSES + feedback memory files as evidence of the discipline pattern. |
| **COMP-027** | §314.4(c)(7) — change management | See `COMP-013` + `COMP-014` | Cross-ref | (cross-ref) | (cross-ref) |
| **COMP-028** | §314.4(d) — monitoring | Continuous monitoring via Cloud Monitoring | Implemented per `COMP-018` | `MET` | Cross-ref. |
| **COMP-029** | §314.4(e) — training | Security awareness training program | No program today | `GAP` | Solo founder; document the self-training cadence (whitepaper re-reads + recurring-bug catalog re-reads). |
| **COMP-030** | §314.4(f) — vendor management | Vendor risk assessment | Inherited from GCP SOC 2; no formal own program | `PARTIAL` | **Action.** Document vendor list (GCP, Stripe, Brevo, Twilio) + their compliance posture in `docs/policies/VENDOR-RISK-MANAGEMENT.md`. |
| **COMP-031** | §314.4(g) — **data retention enforcement (tenant-declared)** | Storage-class tiering documented per whitepaper §8.5; tenant-declarable retention not yet implemented | `PARTIAL` | **Action.** Tenant-side retention rules: column `tenant_compliance_settings.data_retention_days` with cron-driven crypto-erase. ~1-2 days work. POST-### candidate; surfaced by AI Mode review 2026-05-13. |
| **COMP-032** | §314.4(h) — written program | Information security program document | Gap | `GAP` | Pair with `COMP-026`. |
| **COMP-033** | §314.4(i) — incident response plan | Implemented per `COMP-012` | Implemented | `MET` | Cross-ref. |
| **COMP-034** | §314.4(j) — board reporting | Quarterly board reporting | N/A (solo) | `N/A` | Document as solo-founder posture; revisit on funding round. |

---

## HIPAA — Security Rule (45 CFR § 164.308–.312)

### Administrative Safeguards (§164.308)

| ID | Section | Control | Current state | Status | Evidence / next |
|---|---|---|---|---|---|
| **COMP-035** | §164.308(a)(1) — security management process | Risk analysis + risk management | See `COMP-016`, `COMP-022` | `GAP` | Pair. |
| **COMP-036** | §164.308(a)(2) — assigned security responsibility | See `COMP-021` | See `COMP-021` | `GAP` | Pair. |
| **COMP-037** | §164.308(a)(7)(i) — contingency plan | DR + BCP | Implemented per `COMP-019` | `MET` | Cross-ref. |
| **COMP-038** | §164.308(a)(7)(ii)(C) — **emergency mode operation plan** | "Kill switch" via `gcloud iam service-accounts disable` (whitepaper §16) is binary on/off; HIPAA prefers read-only degraded mode to preserve PHI availability | `GAP` | **Action.** Document + implement read-only emergency mode: tenant.status → `incident_readonly` flag enforced at api-gateway. Existing 4-state subscription model (per `memory/project_subscription_state_model.md`) provides the substrate; add a 5th state for incident response. POST-### candidate. |
| **COMP-039** | §164.308(b) — business associate agreements | **BAA template required for healthcare tenants** | No BAA template today | `GAP` | **Action.** Draft `docs/policies/BAA-TEMPLATE.md` modeled on AWS / GCP BAA structure; reviewed by counsel before use. Programmatic gate: tenants flagged `hipaa: true` (see `COMP-007`) must have a signed BAA on file before activation. |

### Technical Safeguards (§164.312)

| ID | Section | Control | Current state | Status | Evidence / next |
|---|---|---|---|---|---|
| **COMP-040** | §164.312(a)(1) — access control | See `COMP-001` through `COMP-007` | Implemented | `MET` | Cross-ref. |
| **COMP-041** | §164.312(a)(2)(iii) — automatic logoff | Session idle timeout enforced | Implemented per whitepaper §4.4 | `MET` | `auth-service/routes/session.js` IDLE_TIMEOUT_SEC + ABSOLUTE_MAX_SESSION_SEC; tested in suite. |
| **COMP-042** | §164.312(b) — audit controls | Immutable 7-year audit vault | Implemented per `COMP-010` | `MET` | Cross-ref. |
| **COMP-043** | §164.312(c)(1) — integrity controls | CRC32C + SHA-256 hashing | Implemented per whitepaper §27 | `MET` | Cross-ref. |
| **COMP-044** | §164.312(d) — person/entity authentication | MFA mandatory | See `COMP-003` | `MET` | Cross-ref. |
| **COMP-045** | §164.312(e)(1) — transmission security | TLS 1.2+ (1.3-only ratchet planned for healthcare/financial tenants) | Implemented per `COMP-002`; TLS 1.3-only enforcement queued | `PARTIAL` | **Action.** `infra/load-balancer.tf` SSL policy ratchet to TLS 1.3-only. Verify zero non-modern clients first. ~1 hour. POST-### candidate; surfaced 2026-05-13. |

---

## Open architectural calls (need Ben's decision before queuing as BACKLOG)

### 1. Healthcare-tier-gate (COMP-007 + COMP-039)

**Question.** Should the platform programmatically enforce that any tenant
flagged `hipaa: true` cannot sit on Starter/Pro/Pro+ tiers (shared
DB) — and how is the flag set / verified?

**Options.**
(a) `tenants.compliance_flags` jsonb column; tenant self-attests during
    signup; flag locks tier to Business+ at sign-up; downgrade attempt
    on a flagged tenant fails closed.
(b) Same as (a) but flag requires an operator-side review/approval
    before activation (BAA on file, etc.).
(c) Skip programmatic gate; rely on contract terms + tier pricing to
    self-select (high-risk for the platform's "fail-closed" posture).

**Recommendation.** (b) — programmatic + operator review. Aligns with
`feedback_unsafe_patterns_must_fail_closed.md`. ~1-2 days work.

### 2. Read-only emergency mode (COMP-038)

**Question.** Replace the binary kill-switch with a graduated incident-
response posture that preserves data availability (especially for
HIPAA / GLBA tenants where availability is itself a regulated
property).

**Options.**
(a) 5th tenant status (`incident_readonly`) blocked at gateway for
    POST/PUT/PATCH/DELETE; reads still served. Existing tenant-status
    enforcement in gateway extends cleanly.
(b) Service-level read-only flag at api-gateway (platform-wide
    incident response).
(c) Per-tenant read-only triggered by automation rules.

**Recommendation.** (a) for tenant-specific incidents; (b) for
platform-level. Layer both. Aligns with the 4-state subscription model
already designed.

### 3. Tenant-declared data retention (COMP-031)

**Question.** Tenants today can't declare custom data retention rules;
the platform tiers down to Archive at 1095 days but doesn't auto-erase.
GLBA §314.4(g) requires the tenant be able to enforce shorter retention
on their own data.

**Options.**
(a) Tenant compliance settings table with `data_retention_days` (per
    data class — documents, audit logs, sign envelopes); nightly cron
    crypto-erases keys for tenant data older than the limit. Audit
    log stays under platform retention.
(b) Per-tenant retention policy at GCS bucket level (only viable on
    Business+ dedicated buckets).

**Recommendation.** (a) — works on shared + dedicated tiers uniformly.
Audit-trail retention stays platform-controlled (7-year lock); tenant-
declarable retention applies only to tenant business data. ~1-2 days.

---

## Quick-win technical hardening (low effort, high audit signal)

These don't need new architecture decisions; they're code changes that
strengthen specific controls. Suitable for one focused session each.

| ID | Action | Effort | Audit signal |
|---|---|---|---|
| **COMP-046** | TLS 1.3-only enforcement (LB SSL policy ratchet) | 1 hour | GLBA §314.4(c)(5) strong-cryptography |
| **COMP-047** | HMAC payload `X-Timestamp` field (5s replay window) | half-day | SOC 2 CC6.6 defense-in-depth |
| **COMP-048** | Upload-scanner: file extension ↔ MIME magic strict match (verify completeness — partial today) | 2 hours | SOC 2 CC6.3 malicious-code prevention |
| **COMP-049** | GCS Object Lock destructive test (prove 7-year lock rejects superuser delete) — produces audit-ready artifact | 1 hour | HIPAA §164.312(b) audit-control integrity proof |
| **COMP-050** | Secret-rotation audit-log linkage (each rotation event creates `audit_vault` entry) | 2-3 hours | SOC 2 CC8.1 change-management traceability |

---

## Pre-audit document checklist (independent of code)

These are documents to write, not systems to build. Each is the
bottleneck for advancing toward Type II readiness.

- [ ] **Information Security Policy** (`docs/policies/INFORMATION-SECURITY-POLICY.md`) — exists per whitepaper, verify current
- [ ] **Access Control Policy** (`docs/policies/ACCESS-CONTROL-POLICY.md`) — exists, verify current
- [ ] **Incident Response Policy** (`docs/policies/INCIDENT-RESPONSE-POLICY.md`) — exists, verify current
- [ ] **Disaster Recovery Plan** (`docs/policies/DISASTER-RECOVERY-PLAN.md`) — exists, verify current
- [ ] **Business Continuity Plan** (`docs/policies/BUSINESS-CONTINUITY-PLAN.md`) — exists, verify current
- [ ] **Risk Assessment Matrix** (`docs/policies/RISK-ASSESSMENT.md`) — **NEW**, draft pending
- [ ] **Vendor Risk Management** (`docs/policies/VENDOR-RISK-MANAGEMENT.md`) — **NEW**, draft pending
- [ ] **BAA Template** (`docs/policies/BAA-TEMPLATE.md`) — **NEW**, counsel-reviewed
- [ ] **System Description** (auditor will provide template) — for SOC report §3
- [ ] **Change-Management SOP** documenting how the solo-founder development model maps to CC8.1 controls — **NEW**

---

## Maintenance

**When adding a new COMP-### item.** Pick the next available number in
the relevant framework section. Link to the whitepaper section that's
the authoritative claim and to any BACKLOG `POST-###` if remediation
is queued.

**When status changes.** Update `Current state` and `Status` columns.
Note the change in a one-line `Last update` row at the bottom of the
relevant section if useful for audit trail (the git history of this
file is the canonical record).

**When a third-party AI review surfaces new gaps.** Fact-check each
claim against current code before adding as a `COMP-###`. The AI Mode
review 2026-05-13 surfaced ~10 items; this register reflects only the
verified ones plus the unambiguous gaps.

---

## Last update

2026-05-13 — Initial creation post-Phase B Batch 3 + gateway fix
saga. Skeleton populated from `symlfy-baas/SECURITY-WHITEPAPER.md` §27
compliance assessment table + Google AI Mode review feedback. 50
initial COMP-### entries logged; 3 open architectural calls; 5
quick-win hardening items; 10-item pre-audit documentation checklist.

2026-05-13 (late) — `COMP-051` + `COMP-052` added after code audit
of `auth-service/routes/services.js` confirmed the AI Mode claim about
`block_internal` flag tampering. Audit also surfaced the adjacent
`path_prefix` collision concern (`COMP-052`). Both bundled under
remediation `POST-067` in BACKLOG. ~half-day fix, security-boundary
edit — must go through `feedback_review_before_deploy.md` discipline
before shipping (trace matrix + new regression tests + non-prod
verification where possible).

Cross-refs:
- `symlfy-baas/SECURITY-WHITEPAPER.md` §27 (authoritative compliance
  assessment table)
- `BACKLOG.md` POST-066 (canary deploys — addresses COMP-013)
- `RECURRING-BUG-CLASSES.md` (operational discipline catalog —
  evidence for COMP-026 secure SDLC)
- `memory/feedback_unsafe_patterns_must_fail_closed.md` (the locked
  posture this register operationalizes)
