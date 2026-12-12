# Module: platform-ops

Load when: hosting or infrastructure config is in scope (hosting platform files, serverless config, Docker/Kubernetes, reverse proxy, DNS notes, logging, monitoring).

## Plain-language goal
Make sure the place where the app runs is not left open, does not leak through logs, and you would notice trouble.

## Verify
1. Exposed services: admin panels, debug endpoints, databases or dashboards reachable from the internet; default credentials.
2. Production settings: debug off, verbose errors off, source maps, directory listing, test routes removed.
3. Transport: HTTPS enforced, HSTS; certificate validation not disabled (`rejectUnauthorized: false`, `verify=False`).
4. Serverless and cost: functions that can be called without limit (denial of wallet): concurrency caps, timeouts, request size limits, budget alerts.
5. Logging: useful security events (login failures, permission denials); no secrets, tokens or personal data; access to logs.
6. Monitoring and alerts: someone is told when something breaks or spikes (`USER-ATTESTED`).
7. Preview and staging environments: not public with real data; protected by authentication.
8. IAM and roles: no wildcard permissions; separate roles per service.
9. Incident basics: who rotates keys and how, where backups are.

## Typical NOT VERIFIED
Everything configured in the hosting dashboard; live headers; real exposure from outside.

Risk cards: RC-07, RC-16, RC-11.
