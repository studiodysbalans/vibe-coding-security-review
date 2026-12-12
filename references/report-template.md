# Report template

Write in the user's language, plain words, no shaming ("this is common in fast AI-assisted builds"). Explain every term at first use. Do not write the report into the audited repo without consent.

```markdown
# Security review: <audit unit>

**Mode:** red-flag-triage | change-review | focused-review | full-audit
**Snapshot:** <commit/branch or fingerprint>  **Date:** <date>
**Weight:** <LOW|MEDIUM|HIGH|CRITICAL> (preliminary/confirmed) because <reasons>
**Rounds completed:** <n of minimum>  (full-audit and focused-review only)

## 1. Bottom line
<2-4 sentences: what was reviewed, what matters most, what happens next. Use the mandatory limitation text for the mode (protocol 10.2).>

## 2. What was and was not covered
- Covered: <scope and dependency map>
- Not covered / out of scope: <list>
- NOT VERIFIED: <control> - why - who can check - how

## 3. Findings (most serious first)
For each significant finding, one risk card (references/risk-cards.md):
- F-001 <title> | Severity | Confidence | Status | Evidence tag | Location
- What can happen / Who is affected / Likelihood / Reversibility
- Fix plan (steps) / How to verify

## 4. Smaller findings
Table: ID | severity | location | one-line fix.

## 5. Fix plan and order
1. <step> (why first)  2. ...

## 6. What only you can check on the live system
<dashboard and production checklist from modules; answers recorded as USER-ATTESTED>

## 7. Next step
<re-audit scope, or escalation to a deeper mode>
```

## Mandatory statements

**Always:** "This review reads code and configuration. It cannot prove the absence of problems."

**Mode text:** see protocol section 10.2.

**Focused review, always add** (protocol 10.4): several focused reviews are not equal to a full audit, because the seams between areas, attack chains across areas, unselected areas, different snapshots, the missing whole-scope challenge round and the missing global re-audit are not covered.

**Readiness statement** (full-audit only, only when protocol 10.3 conditions all hold): "No verified CRITICAL or HIGH findings within the audited scope at snapshot <id>. This does not cover <NOT VERIFIED and excluded items>. Before publishing, you still need to check: <list>. Reviewing a local copy does not prove the live system behaves the same."

If the conditions do not hold, write: "No readiness statement. Reason: <incomplete rounds | open significant findings | fixes not re-audited | snapshot changed>."

Never write "secure", "safe", "approved" or "ready to publish" outside the readiness statement.
