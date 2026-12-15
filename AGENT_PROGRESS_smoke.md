# Agent progress — local container smoke (main)

Goal: prove the image works end to end as a real container (fake VMRay + fake IdP containers, driver on the host).
Harness: scripts/smoke/ + `npm run smoke`. Docker objects all prefixed `vmraymcp-smoke`, image `vmraymcp:smoke`,
host ports 39300-39399.

## Done
- Clean-context build (`git archive HEAD | docker build -`): OK, 280 MB, user node (uid 1000), HEALTHCHECK present.

## Next
- fake VMRay server (TLS front + control port), fake IdP (TLS JWKS + mint), driver, scenarios, run 1 + run 2.

## Findings
- (none yet)
