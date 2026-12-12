# Module: forms-abuse

Load when: any public form, contact or sign-up endpoint, comment box, webhook receiver, email sending, or bot protection (captcha/Turnstile).

## Plain-language goal
Stop strangers or bots from using your forms to send spam, burn your quota or reach your data.

## Verify (a bot-protected form is audited as one chain)
1. The form and its client script; third-party scripts loaded by the page (and their privacy effect).
2. The server endpoint: input validation, size limits, allowed methods, CORS and origin check.
3. Bot token: verified **server-side** with the provider's verification call; the check cannot be skipped by omitting the field; failure blocks processing; token single use; hostname/action checked where supported.
4. Secrets: bot-protection secret key and email/API keys only on the server.
5. Rate limits by IP, account and endpoint; limits that survive across serverless instances (shared store), not an in-memory counter.
6. What the endpoint triggers: emails (header injection, use as spam relay), database writes, third-party calls, files stored.
7. Logging: no personal data or secrets in logs; retention.
8. Provider settings (allowed hostnames, modes, email sending limits): `NOT VERIFIED` unless the user attests.

Do **not** load payments, multi-tenancy or AI modules because of a form, unless the pre-scan or the code shows them.

## Typical NOT VERIFIED
Provider dashboards; real delivery behaviour; whether limits hold across instances.

Risk cards: RC-06, RC-07, RC-13.
