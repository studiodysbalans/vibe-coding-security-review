# Module: supply-chain-ci

Load when: always in `full-audit` (lens C); otherwise when manifests, lockfiles, CI workflows, Dockerfiles or install scripts are in scope.

## Plain-language goal
Make sure the code you pull in and the automation that builds and ships your app cannot be turned against you.

## Verify
1. Dependency names: AI assistants sometimes invent package names. Check each unfamiliar or recently added name exists on the official registry, has a plausible history and owner, and is not a near-miss spelling of a popular one ("slopsquatting"). Use registry pages the user can open or the pre-scan name list; if you cannot check, `NOT VERIFIED`.
2. Manifest and lockfile agree; lockfile committed; installs use the lockfile in CI.
3. Floating versions (`latest`, `*`), git or URL dependencies, unpinned container images.
4. Lifecycle scripts (`postinstall`, `prepare`): read what they run.
5. Known-vulnerable versions: advisories (an audit tool result is `TOOL` evidence only; exploitability still needs reading).
6. CI workflows: dangerous triggers (`pull_request_target`, `workflow_run` with untrusted checkout), `permissions: write-all`, untrusted expressions in `run:` (issue titles, branch names), third-party actions by moving tag instead of commit hash, secrets exposed to forks, deploy keys.
7. Docker: runs as root, secrets in build args or layers, `latest` tags, broad `COPY .` that includes `.env`.
8. Build output and source maps: not leaking secrets or internal paths.

## Typical NOT VERIFIED
Registry-side reputation of packages you could not look up; CI settings stored in the hosting platform.

Risk cards: RC-10, RC-11, RC-01.
