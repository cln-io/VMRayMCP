# Agent progress — finish /diagnose (main)

Steps: 1 merge feature/diagnose · 2 browser test the page + fixes · 3 smoke scenarios for diagnose · 4 docs + cleanup + CI.

## Done
- STEP 1: merged feature/diagnose --no-ff (clean: the branch was already on main 31c02f5); gen:groups no diff;
  verify (518 tests) + build green; dist/diagnose/public + dist/cli present. Image: the Dockerfile builds from
  src/ (allow-listed) so the public assets and the CLI land in dist/ of the runtime stage; migration 2 unique.
  AGENT_PROGRESS_diagnose.md folded here and removed.

- STEP 2 (in progress): e2e world (e2e/world.ts, e2e/serve.ts; built server + fake VMRay + JWKS on 127.0.0.1:39310).
  Fixed: f87cb7b Referrer-Policy (browser login was 403), 865e1db→46d4a11 credential mask (no_token counted as
  'other'; coordinator review: now fail-closed with a prose allow-list; CLI output now scrubbed), body-limit wording.

## Next
- STEP 2: CSS/layout fixes (area labels, card stretch, narrow overflow, dark button contrast, env defaults toggle),
  then e2e spec + npm run test:e2e, screenshots.
