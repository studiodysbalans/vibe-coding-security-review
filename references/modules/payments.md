# Module: payments

Load when: a payment provider, checkout, subscriptions, credits, prices, coupons, or entitlements appear in code or manifests. Not otherwise.

## Plain-language goal
Make sure the amount charged and the access granted are decided by your server and the provider, never by the browser.

## Verify
1. Price and quantity: computed server-side from your own catalogue; client-sent amounts ignored.
2. Entitlement: access granted from a **verified webhook** or a server-side provider query, not from the success redirect page.
3. Webhooks: signature verified over the raw body with the signing secret; replay and duplicate events handled (idempotency); unknown event types ignored safely.
4. Order/state machine: cannot skip steps, reuse a paid session, or pay once and claim twice (race conditions on credit/coupon redemption: atomic update).
5. Coupons, credits, refunds, trials: limits, stacking, abuse by repeated sign-up.
6. Keys: live vs test separated; restricted keys; no secret key in the client.
7. Failure paths: failed or disputed payment revokes access; partial failures leave consistent data.
8. Personal and financial data: card data never touches your server (use the provider's hosted fields); records kept as required.
9. Legal and accounting duties: outside this skill; mention and refer.

## Typical NOT VERIFIED
Provider dashboard settings (webhook list, live mode); real payment flows (never test with real cards in production).

Risk cards: RC-08, RC-07.
