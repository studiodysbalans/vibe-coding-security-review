# Security & Compliance Audit Protocol for AI-Coded Applications

> **Purpose:** A practical audit protocol for applications created or substantially modified with LLMs and AI coding assistants.
>
> **Core principle:** The goal is not to prove that an application is "safe". The goal is to systematically discover security, privacy, compliance, architectural and AI-specific risks, document evidence, distinguish verified facts from uncertainty, and provide a reproducible path to remediation and re-audit.

---

## 0. Purpose, Scope & Operating Principles

This protocol turns a security checklist into an **audit procedure**.

It is intended for applications built with tools such as Claude, Codex, Cursor, Copilot, Bolt and similar AI-assisted development environments.

The audit should cover:

- application code,
- configuration,
- dependencies,
- authentication and authorization,
- APIs,
- databases,
- integrations,
- AI/LLM functionality,
- privacy and data flows,
- deployment and infrastructure configuration,
- CI/CD,
- business logic,
- and observable production-facing behavior where available.

### 0.1 The auditor must not assume

Do not treat any of the following as proof of security:

- a function being named `secure`, `validate`, `admin` or `sanitize`,
- a comment claiming that something is protected,
- the presence of a security library,
- frontend validation,
- an existing privacy policy,
- an existing cookie banner,
- `npm audit` alone,
- successful application startup,
- a passing test suite,
- the absence of an obvious exploit,
- or a developer's assertion that a control exists.

**Verify the actual implementation and configuration.**

### 0.2 PASS requires evidence

A control should only be marked `PASS` when the implementation can actually be verified.

Use:

- `PASS` — verified and adequately implemented.
- `FAIL` — a concrete security/compliance problem was verified.
- `PARTIAL` — a control exists but is incomplete or insufficient.
- `NOT APPLICABLE` — the control genuinely does not apply.
- `NOT VERIFIED` — the required evidence or access is unavailable.

**NOT VERIFIED is never equivalent to PASS.**

### 0.3 Separate severity from confidence

Every finding should distinguish:

```text
Severity: CRITICAL / HIGH / MEDIUM / LOW / INFO
Confidence: HIGH / MEDIUM / LOW
```

A potentially serious issue with incomplete evidence should not be presented as a confirmed vulnerability.

---

# 1. Audit Workflow

The skill should follow this order unless the project structure makes a different sequence necessary.

```text
1. Establish scope
2. Discover architecture
3. Inventory attack surface
4. Identify assets and trust boundaries
5. Build a lightweight threat model
6. Audit security controls
7. Audit privacy/data flows
8. Audit AI-specific functionality
9. Perform negative/abuse-oriented testing where possible
10. Record evidence
11. Classify findings
12. Produce remediation order
13. Identify unverified areas
14. Re-audit after fixes
```

Do not begin by blindly running a generic checklist.

First determine **what actually exists in the application**.

---

# 2. Scope & Audit Preconditions

Record:

```text
Application:
Repository:
Commit / branch / tag:
Audit date:
Environment(s) reviewed:
Deployment platform:
Auditor:
```

Identify which materials are available:

- source code,
- Git history,
- package manifests,
- lockfiles,
- environment configuration,
- infrastructure configuration,
- CI/CD configuration,
- database schema/migrations,
- API documentation,
- deployment configuration,
- privacy/legal documents,
- test suite,
- running application,
- staging environment,
- production environment.

Explicitly record what was **not available**.

---

# 3. Application & Architecture Discovery

Before security testing, determine:

- frontend framework,
- backend/runtime,
- database,
- authentication provider,
- hosting/deployment platform,
- storage provider,
- payment provider,
- email provider,
- analytics,
- monitoring,
- AI/LLM providers,
- external APIs,
- queues/jobs,
- cron/scheduled functions,
- webhooks,
- serverless functions,
- containers,
- CDN/proxy/WAF,
- feature flags.

Produce a concise architecture map:

```text
User
 ↓
Frontend
 ↓
API / Server Actions
 ↓
Business Logic
 ├── Database
 ├── Storage
 ├── External APIs
 ├── Payment Provider
 ├── Email Provider
 └── AI Provider
```

Adapt this map to the actual application.

---

# 4. Asset Inventory & Trust Boundaries

Identify what needs protection.

Typical assets:

- user accounts,
- authentication credentials,
- session tokens,
- personal data,
- uploaded files,
- business data,
- payment information,
- API keys,
- database credentials,
- AI provider credentials,
- generated content,
- proprietary prompts,
- source code,
- administrative functions,
- credits/balance,
- subscriptions,
- invoices,
- audit records.

Identify trust boundaries:

```text
Anonymous user
    ↓
Public frontend
    ↓
Authenticated session
    ↓
Application backend
    ↓
Database / storage
    ↓
Third-party services
```

For each boundary ask:

- What data crosses it?
- Who controls the data?
- Is authentication required?
- Is authorization enforced?
- Is the data trusted?
- Can the user influence it?

---

# 5. Threat Model

The threat model should be proportional to the application.

Consider at minimum:

- anonymous attacker,
- authenticated low-privilege user,
- malicious user attacking another user,
- compromised third-party integration,
- malicious uploaded content,
- malicious external content,
- prompt injection,
- compromised dependency,
- leaked credential,
- insider/admin misuse where relevant.

For each important asset identify:

```text
Asset:
Threat:
Attack surface:
Existing control:
Evidence:
Residual risk:
```

Do not invent threats unrelated to the application's actual architecture.

---

# 6. Attack Surface Inventory

Enumerate, where applicable:

- public routes,
- authenticated routes,
- admin routes,
- API endpoints,
- server actions,
- server-side functions,
- webhooks,
- cron jobs,
- background jobs,
- file upload endpoints,
- file download endpoints,
- OAuth callbacks,
- authentication endpoints,
- password reset endpoints,
- payment endpoints,
- AI tool endpoints,
- debug/test endpoints,
- internal APIs,
- preview/staging deployments.

The purpose is to ensure the audit covers **what exists**, rather than what the auditor expects to exist.

---

# 7. Secrets & Configuration

## 7.1 Secret leakage

Check for:

- API keys in frontend code,
- private keys,
- database credentials,
- service-account credentials,
- tokens,
- hardcoded passwords,
- secrets in Git history,
- secrets in build output,
- secrets in logs,
- secrets in public environment variables.

Public environment variables such as:

```text
NEXT_PUBLIC_*
VITE_*
PUBLIC_*
```

must never contain secrets.

Secret-dependent external API calls should be performed server-side.

## 7.2 Repository scanning

Where tooling is available, inspect with appropriate secret scanners such as:

- git-secrets,
- TruffleHog,
- equivalent repository scanners.

Do not treat a clean scanner result as proof that secrets cannot exist.

## 7.3 Environment separation

Check separation between:

```text
local
development
preview
staging
production
```

Verify that:

- preview environments do not unnecessarily receive production secrets,
- staging does not unnecessarily access production databases,
- test credentials are not production credentials,
- debugging is disabled in production.

---

# 8. Authentication

Audit the complete authentication lifecycle.

## 8.1 Registration

Check:

- email verification,
- duplicate account handling,
- user enumeration,
- password policy,
- brute-force protection,
- credential stuffing resistance.

## 8.2 Login

Check:

- rate limiting,
- brute-force protection,
- enumeration,
- secure session creation,
- error handling,
- MFA where appropriate.

## 8.3 Password reset

Check:

- token entropy,
- expiration,
- single use,
- invalidation,
- enumeration,
- session invalidation after reset where appropriate.

## 8.4 Session management

Check:

- session fixation,
- expiration,
- revocation,
- logout,
- password-change behavior,
- privilege-change behavior,
- concurrent sessions,
- cookie scope.

---

# 9. Authorization & Access Control

Authentication answers:

> Who are you?

Authorization answers:

> Are you allowed to perform this operation on this resource?

Authorization must be enforced server-side.

## 9.1 BOLA / IDOR

For every resource identified by user-controlled IDs, verify ownership or authorization.

Example:

```text
GET /api/invoices/101
```

must not become a mechanism for user A to retrieve user B's invoice simply by changing `101` to another valid ID.

## 9.2 Privilege escalation

Test:

- normal user → admin endpoint,
- user → another user's resource,
- user → another organization's resource,
- manipulated role,
- manipulated tenant/account ID,
- hidden admin routes.

## 9.3 Multi-tenancy

If the application contains:

```text
tenant_id
organization_id
workspace_id
team_id
account_id
```

verify tenant isolation at every relevant data access.

Do not rely solely on client-side tenant selection.

---

# 10. JWT, Cookies & Session Tokens

Check:

- signature verification,
- algorithm restrictions,
- expiration,
- issuer/audience validation where applicable,
- token revocation strategy,
- secure storage,
- cookie attributes,
- token leakage.

For browser sessions, prefer appropriately configured cookies:

```text
HttpOnly
Secure
SameSite
```

Avoid storing sensitive session tokens in `localStorage` when a secure cookie-based architecture is appropriate.

---

# 11. Input Validation & Injection

All externally controlled input must be treated as untrusted.

Validate on the server.

## 11.1 SQL Injection

Use:

- parameterized queries,
- safe ORM/query-builder APIs.

Avoid string concatenation into SQL.

## 11.2 NoSQL Injection

Check whether user input can alter query operators or query structure.

## 11.3 Command Injection

Inspect:

- shell execution,
- `child_process`,
- Python `subprocess`,
- system commands,
- dynamic arguments.

## 11.4 Template Injection

Check server-side template rendering and any user-controlled template expressions.

## 11.5 Unsafe deserialization

Check mechanisms such as:

- unsafe object deserialization,
- `pickle`,
- unsafe YAML loading,
- dynamic evaluation.

## 11.6 Dangerous dynamic execution

Search for:

```text
eval
Function
dynamic code generation
unsafe dynamic imports
```

and determine whether untrusted input can influence execution.

---

# 12. XSS

Check:

- reflected XSS,
- stored XSS,
- DOM XSS,
- unsafe HTML rendering,
- Markdown rendering,
- rich-text editors,
- SVG,
- user-generated content.

Review dangerous constructs such as:

```text
dangerouslySetInnerHTML
v-html
innerHTML
```

Where HTML must be rendered, use appropriate sanitization.

Do not treat a sanitization library as sufficient without verifying how and where it is applied.

---

# 13. CSRF

For state-changing operations, verify appropriate CSRF protections.

Check:

- SameSite cookies,
- CSRF tokens where required,
- origin/referer validation where appropriate,
- cross-origin behavior,
- whether bearer-token APIs have a different threat model.

Do not blindly apply the same CSRF model to every architecture.

---

# 14. CORS

Check:

- allowed origins,
- credentials,
- methods,
- headers,
- preflight behavior.

Avoid:

```http
Access-Control-Allow-Origin: *
```

for sensitive authenticated APIs.

Never combine wildcard origins with credentialed requests.

---

# 15. SSRF

If the application can fetch a URL supplied or influenced by a user, audit for SSRF.

Check:

- arbitrary URL fetching,
- redirects,
- localhost,
- private IP ranges,
- internal hostnames,
- cloud metadata endpoints,
- DNS rebinding,
- protocol abuse,
- URL parsing inconsistencies.

Do not assume that blocking one hostname is sufficient.

---

# 16. File Uploads & File Handling

If uploads exist, check:

- size limits,
- file count limits,
- MIME validation,
- actual file signature/magic bytes,
- extensions,
- filename sanitization,
- path traversal,
- storage location,
- public/private access,
- executable content,
- HTML/SVG,
- archive bombs,
- decompression limits,
- malware scanning where appropriate,
- access control for downloads,
- signed URL expiration.

Uploaded files must not automatically become trusted content.

---

# 17. API Security

For every significant endpoint verify:

- authentication,
- authorization,
- input validation,
- output filtering,
- rate limiting,
- resource ownership,
- pagination limits,
- request size limits,
- appropriate HTTP methods,
- error handling,
- sensitive data exposure.

Look for undocumented or forgotten endpoints.

---

# 18. Rate Limiting & Abuse Prevention

Rate limits should be considered for:

- login,
- registration,
- password reset,
- contact forms,
- expensive API calls,
- AI requests,
- file uploads,
- password/email changes,
- payment operations,
- invitation systems,
- public endpoints.

Consider:

- IP limits,
- account limits,
- token/user limits,
- cost-based limits,
- CAPTCHA/Turnstile where appropriate.

Rate limiting should protect both the application and expensive third-party services.

---

# 19. Business Logic & Abuse Cases

Security is not limited to technical injection vulnerabilities.

Test whether users can violate the application's intended business rules.

Examples:

- use a coupon multiple times,
- bypass plan limits,
- change a price client-side,
- access a feature without entitlement,
- repeat a one-time operation,
- skip required workflow steps,
- manipulate credits,
- create unlimited resources,
- obtain duplicate refunds,
- bypass invitation requirements.

For every important workflow ask:

> What happens if the user intentionally performs these steps in the wrong order?

---

# 20. Race Conditions & Idempotency

Pay particular attention to:

- payments,
- refunds,
- credits,
- balances,
- inventory,
- bookings,
- coupons,
- subscriptions,
- webhooks,
- background jobs.

Look for:

```text
check
→ operation
→ update
```

patterns that are not atomic where atomicity matters.

Verify idempotency for operations that may be retried.

---

# 21. Payments & Webhooks

If payments exist, verify:

- webhook signature validation,
- event authenticity,
- idempotency,
- replay resistance,
- duplicate events,
- event ordering,
- server-side price verification,
- subscription state,
- refund authorization,
- payment status from the payment provider.

Never trust a client-side claim that a payment succeeded.

---

# 22. Database Security

Check:

- least-privilege database credentials,
- public exposure,
- connection security,
- sensitive fields,
- access control,
- migrations,
- destructive migrations,
- backups,
- backup access,
- retention,
- encryption where appropriate.

A secure production database does not protect data if an unrestricted backup is publicly accessible.

---

# 23. Storage Security

For object/file storage verify:

- bucket/container visibility,
- object authorization,
- signed URLs,
- expiration,
- path/key predictability,
- upload permissions,
- download permissions,
- cross-user access.

---

# 24. Security Headers & Browser Security

Review, where applicable:

- Content-Security-Policy,
- Strict-Transport-Security,
- X-Content-Type-Options,
- Referrer-Policy,
- Permissions-Policy,
- frame protections,
- HTTPS,
- mixed content.

Do not mark CSP as effective merely because a CSP header exists. Review the actual directives.

---

# 25. Transport Security

Check:

- HTTP → HTTPS,
- secure redirects,
- HSTS,
- secure cookies,
- mixed content,
- externally loaded resources,
- API transport.

---

# 26. Error Handling

Production errors must not expose:

- stack traces,
- source paths,
- database queries,
- credentials,
- internal tokens,
- sensitive identifiers,
- provider secrets.

Compare:

```text
client-facing error
```

with:

```text
internal diagnostic information
```

They should have different purposes.

---

# 27. Logging, Monitoring & Auditability

Check:

- authentication events,
- authorization failures,
- administrative actions,
- important data changes,
- payment events,
- security events,
- webhook failures,
- application errors.

Verify that logs do **not** unnecessarily contain:

- passwords,
- API keys,
- session tokens,
- full payment details,
- unnecessary PII.

Where appropriate, verify:

- monitoring,
- alerting,
- log retention,
- audit trail,
- incident reconstruction capability.

---

# 28. Dependencies & Supply Chain

Audit:

- package manifests,
- lockfiles,
- direct dependencies,
- transitive dependencies,
- known vulnerabilities,
- abandoned packages,
- suspicious packages,
- install scripts,
- dependency confusion,
- typosquatting,
- package provenance where available.

AI-generated dependency recommendations must be independently verified.

Before installing a suggested package, verify:

- package identity,
- official registry,
- reputation,
- maintenance,
- downloads/community signals,
- license,
- known vulnerabilities.

`npm audit` or equivalent is useful but is not a complete supply-chain audit.

---

# 29. CI/CD Security

Inspect:

- GitHub/GitLab workflows,
- build scripts,
- deployment scripts,
- CI secrets,
- artifact handling,
- branch protection,
- workflow permissions,
- preview deployments.

Check whether:

- untrusted pull requests can access production secrets,
- CI logs leak secrets,
- preview environments can access production,
- deployment credentials have excessive privileges,
- workflows can be modified by untrusted contributors.

---

# 30. Infrastructure & Deployment

Adapt this section to the actual platform.

### Containers

Check:

- root execution,
- privileged mode,
- exposed ports,
- writable filesystem,
- secrets,
- base image,
- outdated packages,
- unnecessary services.

### Serverless

Check:

- invocation permissions,
- IAM,
- environment secrets,
- public functions,
- function-to-database permissions.

### Cloud

Check:

- public resources,
- excessive IAM,
- exposed storage,
- security groups/firewalls,
- production/staging separation.

Do not claim infrastructure security has been verified if the auditor only has source-code access.

---

# 31. External Integrations & Data Flow

Create a map of external services.

Example:

```text
User
 ↓
Application
 ├── Stripe
 ├── OpenAI
 ├── Resend
 ├── Analytics
 ├── Sentry
 ├── Storage
 └── Database
```

For each integration document:

```text
Provider:
Purpose:
Data sent:
Credentials:
Authentication:
Returned data:
Retention:
User disclosure:
```

Ask:

- Is the integration necessary?
- Does it receive more data than necessary?
- Is sensitive data disclosed?
- Is the credential appropriately protected?
- Is access limited?
- Does the application's privacy documentation reflect the actual data flow?

---

# 32. AI / LLM Security

If the application uses AI, audit the entire AI data and control flow.

## 32.1 Prompt injection

Check:

- direct prompt injection,
- indirect prompt injection,
- malicious documents,
- retrieved content,
- user-controlled instructions.

Never treat retrieved or user-provided text as trusted instructions.

## 32.2 System prompt exposure

Check whether system prompts or internal instructions can be extracted through normal interaction.

## 32.3 Untrusted model output

Never assume generated output is safe merely because it came from an LLM.

Validate before using it as:

- SQL,
- HTML,
- shell commands,
- code,
- database updates,
- API parameters,
- file paths,
- tool arguments.

## 32.4 Excessive agency

If the model can call tools, identify every tool and its permissions.

For each:

```text
Tool:
Can read:
Can write:
Can delete:
Can communicate externally:
Required authorization:
Validation:
```

Follow least privilege.

## 32.5 AI cost abuse

Check:

- token limits,
- request limits,
- user/account quotas,
- recursion,
- autonomous loops,
- expensive model selection,
- uncontrolled retries.

---

# 33. RAG, Vector Databases & Agent Security

If applicable, check:

- document authorization,
- tenant isolation,
- cross-user retrieval,
- vector-store access,
- document poisoning,
- metadata filtering,
- retrieval permissions,
- stale permissions,
- malicious retrieved content.

A user must not retrieve information merely because the vector database can retrieve it.

---

# 34. AI Data Privacy

Identify all data sent to AI providers.

Check:

- PII,
- confidential business data,
- uploaded documents,
- conversation history,
- prompts,
- system instructions,
- retention,
- provider terms,
- DPA where applicable,
- model-training/data-use settings.

Do not claim that a provider does or does not train on data without verifying the applicable provider/product terms.

---

# 35. Privacy & Personal Data

Map the complete lifecycle:

```text
collect
→ use
→ store
→ share
→ retain
→ delete
```

Identify:

- categories of personal data,
- purpose,
- legal basis where applicable,
- storage,
- recipients,
- processors/subprocessors,
- international transfers,
- retention,
- deletion,
- user rights.

Compare actual application behavior against privacy documentation.

A privacy policy does not prove compliance by itself.

---

# 36. Cookies, Consent & Marketing

Check:

- necessary vs non-essential cookies,
- consent before non-essential tracking,
- rejection mechanism,
- equal prominence of accept/reject where required,
- consent withdrawal,
- consent records,
- marketing opt-in,
- pre-checked boxes,
- unsubscribe mechanism,
- List-Unsubscribe headers where mailbox providers require them (a deliverability requirement, separate from GDPR consent rules).

For email marketing, verify that withdrawal is practical and actually stops the relevant communication.

---

# 37. Age & Children

If the application targets or may process children's data, determine:

- applicable age threshold,
- age-gating requirements,
- parental consent where applicable,
- data minimization,
- child-specific privacy requirements.

Do not assume that one age threshold applies everywhere.

---

# 38. Vibe-Coding-Specific Red Flags

Search actively for patterns such as:

```text
TODO security
temporary
placeholder
mock
for now
bypass
disable
skip
debug
unsafe
verify=false
rejectUnauthorized=false
cors *
admin
test
```

Also inspect:

- commented-out security checks,
- feature flags disabling authorization,
- development-only bypasses,
- mock authentication,
- fake payment success,
- `user.isAdmin || true`,
- hardcoded test accounts,
- unused privileged endpoints,
- dead code exposing functionality.

The objective is not to flag every occurrence blindly. Trace each suspicious construct to determine whether it creates real risk.

---

# 39. Static Analysis

Use appropriate tooling when available:

- linters,
- type checking,
- dependency scanners,
- secret scanners,
- SAST,
- package audits,
- container scanners,
- infrastructure scanners.

Tool output is evidence, not the final judgment.

False positives must be investigated.

---

# 40. Negative & Abuse-Oriented Testing

Where the environment permits, test how the application behaves when the user deliberately violates assumptions.

Examples:

```text
anonymous → protected endpoint
user A → user B resource
normal user → admin endpoint
expired token
invalid token
modified resource ID
modified tenant ID
modified role
modified price
missing field
unexpected field
oversized input
malformed JSON
wrong content type
duplicate request
replayed webhook
untrusted URL
malicious filename
malicious uploaded content
```

The exact tests must be adapted to the application's architecture.

Do not perform destructive tests against production unless explicitly authorized.

---

# 41. Evidence Requirements

Every finding should contain:

```text
Finding:
Severity:
Confidence:
Status:
Location:
Evidence:
Impact:
Attack scenario:
Recommended remediation:
Verification method:
```

Example:

```text
Finding:
BOLA on invoice endpoint

Severity:
HIGH

Confidence:
HIGH

Status:
FAIL

Location:
src/app/api/invoices/[id]/route.ts

Evidence:
Invoice is queried by ID without verifying ownership.

Impact:
Authenticated users may access another user's invoice.

Attack scenario:
User A requests User B's invoice ID.

Recommended remediation:
Enforce ownership/tenant authorization server-side.

Verification:
Repeat request using User A session against User B resource.
```

Evidence should be specific enough for another engineer to reproduce the finding.

---

# 42. Severity

Use:

```text
CRITICAL
HIGH
MEDIUM
LOW
INFO
```

Severity should reflect the concrete impact and exploitability of the finding in the application's actual context.

Do not inflate severity simply because a vulnerability has a dramatic name.

---

# 43. Confidence

Use:

```text
HIGH
MEDIUM
LOW
```

### HIGH

The implementation or behavior directly verifies the finding.

### MEDIUM

Strong evidence exists, but an important part of the behavior could not be fully verified.

### LOW

The finding is plausible but requires additional evidence.

---

# 44. NOT APPLICABLE vs NOT VERIFIED

Use `NOT APPLICABLE` when the feature genuinely does not exist.

Use `NOT VERIFIED` when the feature exists or may exist but evidence is unavailable.

Never convert `NOT VERIFIED` into `PASS`.

---

# 45. Remediation

Do not produce only a large undifferentiated list.

Order remediation by:

1. critical security impact,
2. authentication/authorization failures,
3. exposed secrets,
4. data isolation failures,
5. exploitable business logic,
6. infrastructure exposure,
7. privacy/compliance gaps,
8. lower-impact hardening.

For every important finding provide:

```text
What to change
Where to change it
Why it matters
How to verify the fix
```

---

# 46. Re-Audit & Verification

Security work does not end when a patch is written.

After remediation:

```text
Original finding
 ↓
Patch
 ↓
Re-run relevant test
 ↓
Verify expected behavior
 ↓
Check for regression
 ↓
Close finding
```

A finding should only be marked resolved after verification.

Where a fix changes authorization, data flow, authentication or business logic, check adjacent functionality for regressions.

---

# 47. Final Audit Report

The final report should use this structure:

```text
# Security Audit Report

## Executive Summary

## Audit Scope

## Architecture Discovered

## Attack Surface

## Assets & Trust Boundaries

## Findings

### CRITICAL
### HIGH
### MEDIUM
### LOW
### INFO

## Passed Controls

## Not Applicable

## Not Verified

## Dependency / Supply Chain Status

## Privacy & Compliance Observations

## AI-Specific Findings

## Recommended Remediation Order

## Residual Risk

## Verification Performed

## Limitations
```

The report must clearly distinguish:

- verified fact,
- observed behavior,
- inferred risk,
- unresolved uncertainty,
- external/provider-dependent assumptions.

Do not write:

> "The application is secure."

Prefer:

> "No verified CRITICAL or HIGH findings were identified within the audited scope. The following areas remain NOT VERIFIED..."

---

# 48. Pre-Launch Checklist

## Secrets & Configuration

- [ ] No secrets in frontend code.
- [ ] No secrets committed to repository.
- [ ] Git history checked where appropriate.
- [ ] Production secrets separated from development/preview.
- [ ] Debug configuration disabled in production.

## Authentication

- [ ] Registration reviewed.
- [ ] Login reviewed.
- [ ] Password reset reviewed.
- [ ] Session lifecycle reviewed.
- [ ] Brute-force/rate limiting reviewed.

## Authorization

- [ ] Server-side authorization verified.
- [ ] BOLA/IDOR checked.
- [ ] Privilege escalation checked.
- [ ] Multi-tenant isolation checked where applicable.

## Input & Web Security

- [ ] Server-side validation.
- [ ] SQL/NoSQL injection reviewed.
- [ ] Command injection reviewed.
- [ ] XSS reviewed.
- [ ] CSRF reviewed.
- [ ] CORS reviewed.
- [ ] SSRF reviewed where applicable.
- [ ] File uploads reviewed where applicable.
- [ ] Path traversal reviewed where applicable.

## Business Logic

- [ ] Abuse cases reviewed.
- [ ] Race conditions reviewed where relevant.
- [ ] Idempotency reviewed.
- [ ] Payment logic reviewed where applicable.
- [ ] Webhooks verified where applicable.

## Infrastructure

- [ ] Database access reviewed.
- [ ] Storage permissions reviewed.
- [ ] CI/CD reviewed.
- [ ] Deployment configuration reviewed.
- [ ] Environment separation reviewed.
- [ ] Container/cloud configuration reviewed where applicable.

## Dependencies

- [ ] Lockfile present.
- [ ] Dependencies reviewed.
- [ ] Vulnerability scan performed.
- [ ] Suspicious/AI-suggested packages verified.

## Monitoring

- [ ] Security-relevant events logged.
- [ ] Secrets/PII excluded from logs.
- [ ] Error handling reviewed.
- [ ] Monitoring/alerting reviewed where applicable.

## AI

- [ ] Prompt injection reviewed.
- [ ] Tool permissions reviewed.
- [ ] Model output treated as untrusted.
- [ ] AI data flows reviewed.
- [ ] RAG/vector isolation reviewed where applicable.
- [ ] AI cost abuse reviewed.

## Privacy

- [ ] Personal-data inventory created.
- [ ] Third-party data flows reviewed.
- [ ] Privacy documentation compared with actual behavior.
- [ ] Cookie/consent behavior reviewed.
- [ ] Marketing opt-in/unsubscribe reviewed.
- [ ] Retention/deletion reviewed.

---

# 49. Suggested Skill Mechanics for Open Source Code & Git Repositories

This section describes how the eventual skill should operate when given a local codebase, an open repository, or a Git repository.

## 49.1 General principle

The skill should behave as an **auditor first and coding assistant second**.

Default flow:

```text
DISCOVER
  ↓
MAP
  ↓
AUDIT
  ↓
REPORT
  ↓
ASK / CONFIRM
  ↓
REMEDIATE
  ↓
RE-AUDIT
```

If the user asks only for an audit, stop after the report.

If the user asks for fixes, remediation can follow.

## 49.2 Repository intake

When a repository is available, first inspect:

```text
README
package.json / pyproject.toml / requirements / equivalent
lockfiles
directory structure
environment examples
framework configuration
build configuration
deployment configuration
CI/CD
Dockerfiles
database schema/migrations
API routes
authentication code
storage configuration
AI integrations
payment integrations
tests
```

Do not assume the README accurately describes the implementation. Compare documentation with code.

## 49.3 Git-aware auditing

Where Git history is available, inspect:

- recent commits,
- authentication/security changes,
- dependency changes,
- configuration changes,
- deleted security controls,
- suspicious temporary commits,
- accidentally committed secrets,
- `.env` history,
- generated files,
- security-related TODOs.

If a secret was committed and later deleted, deleting it from the current tree does not necessarily eliminate the exposure.

## 49.4 Route and endpoint discovery

The skill should programmatically enumerate, where possible:

```text
frontend routes
API routes
server actions
server functions
webhooks
cron jobs
admin routes
test/debug routes
```

Then generate an attack-surface table:

| Surface | Auth | Authorization | User Input | External Effect | Status |
|---|---|---|---|---|---|
| `/api/...` | Yes/No | Yes/No | Yes/No | Yes/No | ... |

This table becomes the basis for systematic testing.

## 49.5 Data-flow tracing

For important user-controlled inputs, trace:

```text
Source
 ↓
Validation
 ↓
Transformation
 ↓
Authorization
 ↓
Sensitive sink
```

Examples of sensitive sinks:

- SQL query,
- filesystem operation,
- shell execution,
- HTML rendering,
- external HTTP request,
- database mutation,
- email sending,
- payment operation,
- AI tool invocation.

Prioritize paths where untrusted input reaches a sensitive sink.

## 49.6 Open-source repository mode

For a public Git repository, the skill may additionally inspect:

- repository history,
- public issues if explicitly requested and accessible,
- dependency metadata,
- release artifacts,
- public configuration,
- exposed test credentials,
- documented deployment instructions.

Do not infer private production configuration from public source code.

Clearly distinguish:

```text
Observed in repository
```

from:

```text
Not observable from repository
```

## 49.7 Running application mode

If the application can safely be run locally or in an authorized staging environment, combine:

```text
static analysis
+
configuration analysis
+
dynamic testing
```

Dynamic testing should focus on non-destructive negative cases.

## 49.8 Production safety

Distinguish:

```text
local
test
staging
production
```

Do not perform destructive security testing against production without explicit authorization.

When uncertain, prefer static verification or local/staging reproduction.

## 49.9 Tool-assisted audit

Where available, use:

```text
tests
lint
typecheck
build
dependency audit
secret scanning
SAST
container scanning
infrastructure scanning
```

Tool results are evidence, not the final audit judgment.

## 49.10 Minimal evidence principle

Avoid enormous raw dumps.

For each finding, retain the smallest useful evidence:

```text
file
line/range
relevant code path
observed behavior
reproduction
```

This makes findings easier for Codex, Claude, or a human developer to verify and fix.

## 49.11 Suggested agent loop

```text
PHASE 1 — DISCOVERY
    ↓
Architecture map
Attack-surface map
Asset map
Third-party map

PHASE 2 — STATIC AUDIT
    ↓
Secrets
Auth
AuthZ
Input
Data flows
Dependencies
Infrastructure
AI
Privacy

PHASE 3 — DYNAMIC AUDIT
    ↓
Negative tests
Abuse cases
Authorization tests
Session tests
API tests

PHASE 4 — FINDINGS
    ↓
Evidence
Severity
Confidence
Status

PHASE 5 — REPORT
    ↓
Critical → High → Medium → Low
Not Verified
Not Applicable
Remediation order

PHASE 6 — REMEDIATION
    ↓
Patch
    ↓
Re-run relevant checks

PHASE 7 — FINAL VERIFICATION
    ↓
Close / Reopen findings
Residual risk
Audit limitations
```

## 49.12 The trust rule

The most important behavioral rule for the skill is:

> **It must never claim to have verified something it could not actually inspect, execute, reproduce, or otherwise establish from available evidence.**

A trustworthy audit can say:

```text
PASS
FAIL
PARTIAL
NOT APPLICABLE
NOT VERIFIED
```

It must be comfortable saying:

> **"I don't have enough evidence to tell."**

That is a successful audit outcome, not a failure of the auditor.

