# Module: data-integrity

Load when: a database, migrations, deletion features, bulk operations, background jobs, or data that cannot be recreated.

## Plain-language goal
Make sure a mistake, a bug or an attacker cannot silently destroy or corrupt data you cannot get back.

## Verify
1. Migrations: destructive statements (`DROP`, `TRUNCATE`, column removal, type change) and `ON DELETE CASCADE` chains: what disappears when a parent row is deleted?
2. Environment safety: could dev tools, seed scripts or tests run against the production database (shared connection strings)?
3. Backups and recovery: do backups exist, how often, who can restore, has a restore ever been tried? (`NOT VERIFIED` unless the user attests; mark restore tests as `USER-ATTESTED`.)
4. Deletion features: soft vs hard delete, confirmation, authorization, undo window, audit trail.
5. Concurrency: read-modify-write without transactions or atomic updates; double submissions; counters and balances.
6. Constraints: uniqueness, foreign keys, not-null at database level, not only in code.
7. Bulk and background jobs: idempotent; bounded; safe to run twice; failure behaviour.
8. AI-generated migrations and scripts: reviewed before running on real data.

## Typical NOT VERIFIED
Provider backup settings and retention; point-in-time recovery; restore drills.

Risk cards: RC-09.
