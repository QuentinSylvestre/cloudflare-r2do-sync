# Contributing to this fork

This public fork tracks [R2DO Sync](https://github.com/pc418/cloudflare-r2do-sync). The initial baseline is [1.2.1](https://github.com/pc418/cloudflare-r2do-sync/commit/91eb2ebb4bba60c5895fc27aedffcd038cdae312). The README describes upstream. This fork does not publish releases or deploy services.

## Propose a change

1. Branch from main. Keep one independently reviewable change per pull request.
2. Use synthetic vaults and dummy credentials. Keep personal paths, real notes, identifiers, tokens, logs and deployment configuration out of commits, CI output and screenshots.
3. Describe the behavior before and after the change, affected components, test evidence and rollback considerations. Include a regression test for a fix.
4. Follow the [review policy](SECURITY.md). Let the maintainer decide whether to offer a change upstream.

## Local checks

Use Node 24. From the repository root, run these checks in an isolated environment without production credentials.

```sh
set -e
for component in plugin worker agent
do
  npm ci --ignore-scripts --prefix "$component"
done
node --test scripts/*.test.mjs
for component in plugin worker agent
do
  npm test --prefix "$component"
  npm run typecheck --prefix "$component"
  npm run lint --prefix "$component"
done
npm run build --prefix plugin
node scripts/release-validate.mjs
```

Keep live tests separate. Use a disposable deployment and synthetic data for sync, migration, recovery and mobile testing.

## Upstream changes

Fetch upstream into a separate remote. Compare the exact candidate SHA with the last reviewed upstream SHA and review local differences separately. Use an upgrade branch and a pull request. Record the new upstream SHA and test evidence when accepted. Never automatically merge upstream or copy upstream tags into a release pipeline.
