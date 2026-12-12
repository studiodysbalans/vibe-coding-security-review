---
name: vibe-coding-security-review
description: "Security and compliance audit for apps built with AI coding assistance. Use when building, reviewing or preparing to deploy any web app, script, form or backend endpoint, especially with API keys, user input, authentication, payments, personal data or LLM features."
---

# Vibe Coding Security & Compliance Audit

An audit procedure, not just a checklist. Full protocol: [references/audit-protocol.md](references/audit-protocol.md).

## Core rules

1. Audit first, fix second. If the user asked only for an audit, stop after the report.
2. Never claim to have verified something you could not inspect, run or reproduce.
3. Every control gets one status: `PASS`, `FAIL`, `PARTIAL`, `NOT APPLICABLE` or `NOT VERIFIED`. `NOT VERIFIED` is never `PASS`.
4. Severity (CRITICAL to INFO) and confidence (HIGH to LOW) are rated separately.
5. Every finding has a location, evidence, impact, fix and a way to verify the fix.
6. No destructive testing on production without explicit authorization.
7. Never write "the application is secure". State what was checked and what was not.

## Workflow

1. Scope: record what is available and what is not (protocol §2).
2. Discover the architecture, assets and attack surface (§3 to §6).
3. Audit, reading the matching sections before judging each area:

| Area | Sections |
|---|---|
| Secrets, environments | §7 |
| Authentication, authorization, sessions | §8 to §10 |
| Input, XSS, CSRF, CORS, SSRF, uploads | §11 to §16 |
| API, rate limits, business logic, races | §17 to §20 |
| Payments, database, storage | §21 to §23 |
| Headers, transport, errors, logging | §24 to §27 |
| Dependencies, CI/CD, infrastructure, integrations | §28 to §31 |
| AI, RAG, AI data privacy | §32 to §34 |
| Privacy, consent, children | §35 to §37 |
| AI-generated code red flags | §38 |

4. Run static analysis and negative tests where the environment allows (§39, §40).
5. Record findings with evidence (§41 to §44).
6. Report (§47), order remediation (§45), re-audit after fixes (§46).

Skip areas that do not exist in the application and mark them `NOT APPLICABLE`.

## Legal and privacy notes

- This is not legal advice. Flag anything that needs a lawyer.
- Assume Polish/EU context unless told otherwise.
- GDPR art. 8 applies when an online service offered directly to a child relies on consent. The threshold is 16 unless national law lowers it (not below 13); in Poland treat it as 16 unless current law says otherwise.
- Keep legal duties (consent, withdrawal) apart from technical requirements of providers (e.g. `List-Unsubscribe` headers for bulk mail).
