# Module: identity-access

Load when: any login, account, role, session, API with user-specific data, admin area, magic link, OAuth, or database with per-user rows.

## Plain-language goal
Make sure each person can reach only their own data and actions, and that this is enforced where the data lives, not only in the interface.

## Verify
1. Every route, API handler, server action and function that reads or changes data: is the caller identified, and is the permission checked on the server?
2. Object-level checks: can user A open user B's record by changing an ID (also in file paths, query strings, hidden form fields, GraphQL ids)?
3. Role checks: admin functions reachable by a normal user? Roles taken from a client-sent value?
4. Middleware or layout redirects used as the **only** protection: the handler itself must also check. Hidden menu items protect nothing.
5. Mass assignment: whole request bodies written to the database; fields such as `role`, `is_admin`, `owner_id`, `price`, `plan` accepted from the client.
6. BaaS rules: row-level security on every table with user data, with policies that match ownership; storage rules; privileged keys server-side only. Missing evidence of a policy is `FAIL` for tables in a public schema when the pre-scan flags no RLS statement, or `NOT VERIFIED` if the policy may exist in the dashboard.
7. Server actions and React Server Components: each action is a public endpoint; data passed to client components can be read by the user.
8. Sessions and tokens: expiry, logout invalidation, cookie flags (`HttpOnly`, `Secure`, `SameSite`), JWT signature and algorithm verified, not merely decoded.
9. Login, reset and magic links: tokens random, single-use, short-lived; no account enumeration; throttling on attempts.
10. OAuth and redirects: exact redirect allow-list, `state` checked; open redirects via `next=`/`returnTo=` parameters.
11. Multi-tenant data: every query scoped by tenant; tenant id taken from the session, not the request.
12. Webhooks and internal endpoints authenticated.

## Typical NOT VERIFIED
Provider-side auth settings; policies defined only in the dashboard; behaviour of the live system.

Risk cards: RC-02, RC-03, RC-04.
