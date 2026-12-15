# Agent progress — finish /diagnose (main)

Steps: 1 merge feature/diagnose · 2 browser test the page + fixes · 3 smoke scenarios for diagnose · 4 docs + cleanup + CI.

## Done
- STEP 1: merged feature/diagnose --no-ff (clean: the branch was already on main 31c02f5); gen:groups no diff;
  verify (518 tests) + build green; dist/diagnose/public + dist/cli present. Image: the Dockerfile builds from
  src/ (allow-listed) so the public assets and the CLI land in dist/ of the runtime stage; migration 2 unique.
  AGENT_PROGRESS_diagnose.md folded here and removed.

- STEP 2 done: e2e/diagnose.spec.ts (10 tests, npm run test:e2e, own CI job). Fixes: f87cb7b referrer policy
  (browser login 403), 46d4a11 credential mask fail-closed + CLI scrubbed (no_token counted as other), body-limit
  wording, layout commit (cards in columns, labels, narrow, dark buttons, env toggle), token explainer user-group,
  log poll generation guard, log line alignment. Screenshots: scratchpad e2e-shots/.

## Next
- STEP 3: smoke diagnose scenarios (scripts/smoke/smoke.ts).
