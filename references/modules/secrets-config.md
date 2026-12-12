# Module: secrets-config

Load when: always in `full-audit` (lens C); in other modes when pre-scan shows env files, secret signals, provider keys, CI secrets or deploy config.

## Plain-language goal
Keep passwords, API keys and tokens out of places strangers can read, and make sure a leaked one can be replaced quickly.

## Verify
1. Where secrets live: local `.env`/`.env.local` (never read real values; list key names only), host-side secrets (hosting platform settings), a secret manager.
2. `.env*` ignored by git and absent from the index and history (history: only if the user allows a safe, read-only check; else `NOT VERIFIED`).
3. Separation: dev, staging and production use different keys and databases.
4. Least privilege: keys limited to what the feature needs (read-only where possible, restricted by domain or IP where the provider supports it).
5. Rotation: is there a way and a habit to rotate; what breaks if a key is replaced.
6. CI/CD: secrets stored as CI secrets, not in workflow files; not echoed to logs; not available to pull requests from forks.
7. Leak paths: frontend bundles (public-prefixed env vars such as `NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`), logs, URLs and query strings, build output, repo history, error pages, reports and chat.
8. Browser storage: tokens in `localStorage` are readable by any script on the page.

## Handling a detected secret
Mask it (type, file, line, length). Recommend rotating it and checking provider logs for misuse. Removing it from code is not enough while it is in history. Never ask the user to paste a value into the chat. Never print a value in the report.

## Manual dashboard checklist (user ticks; you cannot see these)
Record each answer as `USER-ATTESTED`, never `PASS`. No access means `NOT VERIFIED`.
- BaaS (Supabase, Firebase, Convex): row-level rules enabled on every table; storage rules; privileged keys (`service_role`, admin SDK) used only server-side; allowed auth redirect URLs.
- Cloud (AWS, GCP, Azure, Cloudflare): no public buckets by accident; roles without wildcards; budget alerts on.
- Auth provider: allowed redirect/callback URLs exact; email confirmation on; password and session settings.
- Payments: webhook signing secret set; live and test keys separated; restricted keys; webhook endpoint list.
- Email/SMS: sender domain verified (SPF, DKIM, DMARC); API key scoped; sending limits.
- Bot protection (captcha/Turnstile): secret key server-side only; hostnames allowed.
- DNS/hosting: no stale records pointing to removed services; HTTPS enforced; preview deployments not public if they use real data.
- AI providers: spend limits set; keys scoped per project.

## Typical NOT VERIFIED
Real secret values; repo history; provider dashboard settings; production environment variables.

Risk cards: RC-01, RC-11, RC-16.
