# Identifiers

> sample_id, submission_id, analysis_id, hashes, URLs and web links.

- `sample_id` (number): a unique file or URL known to VMRay. The same file submitted twice is the same sample.
- `submission_id` (number): one act of submitting. It creates or reuses a sample and starts analyses. Poll it to
  know when results are ready.
- `analysis_id` (number): one analyzer run on a sample (Dynamic = VM run, Web = browser run, Static).
  Screenshots and archives belong to an analysis.
- Hashes are typed by length: 32 hex = md5, 40 = sha1, 64 = sha256. The digest of an empty file is refused (it
  identifies nothing).
- URL samples: VMRay's file name is literally `sample.url`; the URL itself is in `url`. Always show `url`.
- Every object has a `web_url` to open it in the VMRay web interface; cite it in answers.
- Times are ISO-8601 UTC.
