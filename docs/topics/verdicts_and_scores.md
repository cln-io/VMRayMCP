# Verdicts and scores

> The four verdicts, the two scores (score vs vti_score), where threat names come from.

## Verdict
`verdict` is one of:
- `malicious`, `suspicious`: VMRay found evidence;
- `clean`: VMRay's `clean`, `not_suspicious` or `whitelisted` (known good);
- `unknown`: anything else (no result yet, an unexpected value). **`unknown` is never "clean".**

`verdict_raw` keeps VMRay's own word.

## Two scores (do not mix them up)
- `score` (0-100): the **severity** the VMRay web UI shows. When a child sample is malicious the parent shows
  100 too, even if the parent itself did nothing.
- `vti_score` (0-100): the **evidence** found on this sample itself (20 = one of five chips, 100 = five).
  A parent whose verdict came from a child often has a low `vti_score`.

Show `score` as "how bad", use `vti_score` only as "how much evidence on this node". `verdict_reason` explains
the verdict, e.g. "Raised based on a child sample."

## Children, threat names, classifications
VMRay extracts and analyses children: email attachments, embedded or clicked URLs, files in archives, dropped
files. Threat names and classifications mostly live on the deep children (the phishing URL inside a PDF inside
the email). To explain a verdict, look at the children.

## Pending
`pending: true` means every submission of the sample is still running: the verdict and scores are not final.
A sample found by hash can be pending because someone else just submitted it.
