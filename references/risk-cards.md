# Risk cards

Use one card per significant finding, in the user's language, in plain words. Fill the placeholders with facts from the finding. Keep severity (impact) and confidence (how sure) separate. Never print real secrets.

Card fields: **What can happen / Who is affected / Likelihood / Reversibility / Fix plan / How to verify.**

---

## RC-01 Leaked secret
- What can happen: anyone who sees the key can use your account at your cost, read your data or send mail as you.
- Who: you, your users, your provider bill.
- Likelihood: high if the key was ever in a public repo, frontend bundle or log; bots scan for keys within minutes.
- Reversibility: the exposure cannot be undone; the key can be replaced.
- Fix: 1) rotate the key at the provider now; 2) check provider logs for unknown use; 3) move it to server-side secret storage; 4) remove it from code and ignore the file; 5) if it was in git history, treat the old key as burned anyway.
- Verify: the old key is rejected; the new one lives only in the secret store; a search of code and build output finds no key (masked output only).

## RC-02 Missing access check
- What can happen: a logged-in (or anonymous) person opens, changes or deletes other people's data by changing an ID.
- Who: every user whose data sits behind that endpoint.
- Likelihood: high where the endpoint is public and IDs are guessable or leaked.
- Reversibility: data exposure cannot be undone; changes may be recoverable from backups.
- Fix: check identity and ownership on the server inside the handler, for every read and write; take the user id from the session, not the request.
- Verify: with two test accounts, account A gets 403/404 on account B's object for every method.

## RC-03 Open database or storage rules
- What can happen: anyone on the internet reads or writes tables or files directly, bypassing your app.
- Who: all users whose data is in the open table or bucket.
- Likelihood: high; scanners look for these; default settings are often open.
- Reversibility: copies of leaked data cannot be recalled.
- Fix: enable row-level security / restrictive rules; write policies per table (owner only, or explicit public read); keep privileged keys server-side.
- Verify: an anonymous request and a second-user request are denied; the provider's policy list shows a policy for every table.

## RC-04 Weak login, session or password reset
- What can happen: account takeover through guessable reset links, endless login attempts, stolen or never-expiring sessions.
- Who: users and admins.
- Likelihood: medium; rises with public exposure and reused passwords.
- Reversibility: takeover damage may be partly reversible; stolen data is not.
- Fix: random single-use short-lived tokens; attempt throttling; secure cookie flags; logout and password change invalidate sessions; no hint whether an email exists.
- Verify: a reused or expired token fails; attempts are limited; cookie flags present in a response.

## RC-05 Injection and script injection
- What can happen: input is run as database commands or as script in other users' browsers, leaking or altering data and sessions.
- Who: all users; admins are the most valuable targets.
- Likelihood: medium to high where input is concatenated or rendered raw.
- Reversibility: poor for leaked data.
- Fix: parameterised queries; escape or sanitise output; avoid raw-HTML rendering; validate input on the server.
- Verify: crafted test input is stored and shown as plain text; queries use parameters.

## RC-06 Form abuse and bots
- What can happen: spam, fake accounts, your email used to spam others, quota used up.
- Who: you, your senders' reputation, recipients.
- Likelihood: high for any public form.
- Reversibility: reputation damage is slow to repair.
- Fix: verify the bot token on the server, rate-limit with a shared store, validate and cap input, prevent header injection in mail.
- Verify: a request without or with a bad token is rejected; repeated requests are throttled.

## RC-07 Cost explosion (denial of wallet)
- What can happen: someone triggers paid calls (AI, email, SMS, serverless, storage) in a loop and you get a large bill.
- Who: you.
- Likelihood: medium; high for open AI or email endpoints.
- Reversibility: money spent is gone; providers sometimes help.
- Fix: authentication on costly endpoints, per-user and global limits, input and output size caps, provider spend caps and alerts.
- Verify: limits trigger in a test; the budget alert and cap exist (user attests).

## RC-08 Payment trust
- What can happen: someone pays less, pays once and gets more, or gets access without paying.
- Who: you.
- Likelihood: medium where price or entitlement comes from the browser.
- Reversibility: lost revenue is hard to recover; access can be revoked.
- Fix: compute price on the server; grant access only from a verified signed webhook; make redemption atomic; handle duplicates.
- Verify: a forged or replayed webhook is rejected; changed client price has no effect.

## RC-09 Data loss
- What can happen: a migration, a delete, a bug or a bad script erases or corrupts data; backups missing or untested.
- Who: you and your users.
- Likelihood: medium; rises with AI-generated migrations and shared dev/prod databases.
- Reversibility: only as good as the last tested backup.
- Fix: separate environments; review destructive migrations; avoid cascade deletes on important parents; enable backups and test a restore.
- Verify: a restore to a scratch environment works (user attests).

## RC-10 Risky or fake dependency
- What can happen: a package that does not exist, is a copycat, or has been taken over runs code on your machine or server.
- Who: you, your users, your build pipeline.
- Likelihood: low to medium; severe when it happens.
- Reversibility: poor if secrets were taken.
- Fix: confirm each name on the official registry, pin versions, commit the lockfile, disable install scripts for unknown packages, remove unneeded ones.
- Verify: every dependency is known; lockfile matches manifest; installs use the lockfile.

## RC-11 CI and automation exposure
- What can happen: a pull request, issue text or compromised action makes your pipeline leak secrets or deploy code.
- Who: you and all users of what you deploy.
- Likelihood: medium for public repos with permissive workflows.
- Reversibility: secrets must be rotated.
- Fix: least privilege tokens, pin actions to commits, never run untrusted code with secrets, avoid untrusted expressions in shell steps.
- Verify: workflow permissions are minimal; forks cannot read secrets.

## RC-12 AI feature abuse
- What can happen: crafted text makes the AI reveal data, take unwanted actions or burn budget.
- Who: users whose data the AI can reach; you.
- Likelihood: medium; high when the AI has tools or reads untrusted content.
- Reversibility: depends on the action; leaks are permanent.
- Fix: least-privilege tools, human confirmation for risky actions, access control at retrieval, input and output limits, treat model output as untrusted.
- Verify: test prompts (only if you allow dynamic tests) do not cross permission lines.

## RC-13 Personal data and RODO (GDPR) gaps
- What can happen: you collect or share personal data without need, notice or a way to delete it; visitors' IP addresses go to third parties without a basis.
- Who: your users; you (complaints to UODO, claims).
- Likelihood: medium; depends on audience and third-party scripts.
- Reversibility: transfers already made cannot be undone.
- Fix: list data and recipients; remove or self-host third-party resources that need not be remote; add retention and deletion; align the notice with reality; consult a lawyer for legal judgement.
- Verify: page loads show no unexpected third-party hosts; deletion removes data end to end.

## RC-14 File upload
- What can happen: a malicious file is run or served as a page, files of others are read, or storage fills up.
- Who: you and other users.
- Likelihood: medium where uploads are public.
- Reversibility: depends; stored malicious files can be removed.
- Fix: check type by content, limit size, rename server-side, store outside executable paths, private buckets with signed URLs.
- Verify: a disguised file is rejected; another user cannot fetch a file by its name.

## RC-15 Server-side request forgery
- What can happen: your server is tricked into fetching internal addresses or cloud credentials.
- Who: you.
- Likelihood: medium where URLs are user-supplied.
- Reversibility: leaked credentials must be rotated.
- Fix: allow-list hosts, block private and metadata addresses after DNS resolution, limit redirects and size.
- Verify: requests to internal addresses are refused.

## RC-16 Weak hardening and leaky logs
- What can happen: debug pages, verbose errors, missing headers or logs full of tokens and personal data help attackers and leak data.
- Who: you and users.
- Likelihood: medium; individually low impact, they amplify other problems.
- Reversibility: logged data may already be copied.
- Fix: production mode, generic errors to clients, security headers, scrub logs, restrict log access.
- Verify: an error response shows no internals; logs contain no tokens.
