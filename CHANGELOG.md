# Changelog

## Unreleased
### Added
- Initial version: import an OpenAPI file, analyze it with a fully custom LLM prompt, manually
  parse the returned JSON into HTTP request sequences, and feed them into ZAP's History /
  Sites Tree for scanning. Fully isolated from the official `llm` add-on (no shared code or
  dependency).
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
- Vulnerability confirmation: the LLM declares a `match` map (plus optional `match_status` and
  `match_headers`) per request; after executing a sequence the add-on evaluates every criterion
  against the actual response body/status/headers and sets a confirmation flag. Report creation
  and ZAP rule mapping are not yet implemented.

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
- Defaults file `llmscan.env` (endpoint, model, multiple API keys) loaded at ZAP start; searched in `$LLMSCAN_ENV_FILE`, the ZAP home, the working directory and `~/.ZAP`.
- Deterministic Mass Assignment probes planned from the spec (privileged response fields missing from write bodies, e.g. an undocumented `admin` flag), run before the LLM rounds in both the dialog and the API.
- "-" button on the scan dialog to hide it (non-modal) while the scan keeps running.

### Changed
<<<<<<< HEAD
- Prompts now require the final `matching` to describe evidence of the vulnerability and forbid "safe outcome" checks (404, ignored, rejected); the verifier answers `fail` for such checks. Prevents scenarios whose success would raise a false alert (and whose failure would hide a real one).
=======
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
- Mass Assignment confirmation ignores properties the spec documents in request bodies and only accepts a match inside a list when the record belongs to the written one; prompts no longer discourage testing `admin`.
- Large OpenAPI scans now prioritize authentication operations in the first LLM batches and bound each endpoint batch to a conservative 5,400-token input budget, leaving room for system instructions, memo, and output within the requested 8,000-token limit.
- Shared scan memo updates now retain only compact round/tag counters and confirmation state; live response bodies, headers, credentials, tokens, and verbose result details are excluded. Per-batch memo includes the compact reusable auth endpoints/schema and the verified session/cache placeholder guidance so protected endpoints can be exercised without repeating credentials.

<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
### Changed
- Large OpenAPI scans now prioritize authentication operations in the first LLM batches and bound each endpoint batch to a conservative 5,400-token input budget, leaving room for system instructions, memo, and output within the requested 8,000-token limit.
- Shared scan memo updates now retain only compact round/tag counters and confirmation state; live response bodies, headers, credentials, tokens, and verbose result details are excluded. Per-batch memo includes the compact reusable auth endpoints/schema and the verified session/cache placeholder guidance so protected endpoints can be exercised without repeating credentials.

=======
<<<<<<< HEAD
### Changed
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
- LLM response parser is now tolerant to format drift (needed for specs such as Toggle API):
  relative URLs are resolved against the scan target, alternative key names are accepted
  (`scenarios`/`steps`/`endpoint`/`payload`/`save`...), headers/extract may be arrays, `${x}`,
  `{{ x }}` and `{x}` placeholders are normalised, comments/trailing commas/single quotes and
  `<think>` blocks are ignored, and responses cut off by the token limit are repaired (the
  incomplete last element is dropped). Parse rejections are now always printed to the Output panel.

- LLM calls now survive rate limits: HTTP 429/5xx are retried, switching to another configured API
  first and otherwise waiting for the server's "try again in" / `Retry-After` hint (up to 60s; longer
  quota waits fail fast). Auth errors are not retried.
- A random 1-2s pause is inserted between consecutive LLM calls to reduce rate-limit hits.
- Prompts now carry deterministic hints derived from the spec (login endpoint, empty-body creates);
  the response cache can extract plain-text tokens, case-insensitive/nested names and array
  elements (`[-1].id`); baseline repairs are capped (4 LLM calls per scan) so the attack rounds
  keep their token quota.

- Round 1 is now a deterministic reconnaissance when the spec has a login and a register endpoint:
  the add-on registers a disposable user, logs in, then reads/creates ordinary records, so the LLM
  receives real response bodies and a pre-authenticated `{{auth_token}}` (seeded into every
  scenario's cache) instead of guessing; the LLM baseline remains the fallback.
- Mass Assignment prompts now ask for client-supplied primary keys (`id`), forbid invented fields,
  and ask for run-unique values; `AUTH HINT` no longer contradicts the pre-authenticated session.
- The shared memo is built locally (no LLM call; reasoning models returned empty content within 256
  tokens) and lists which scenarios were confirmed.
- Extract paths accept alternatives (`token|access_token|jwt`); `[integer]` request fields are
  generated as arrays; progress is logged to `zap.log` in daemon mode.

- Dataset-independent evidence: `ScanKnowledge` learns from the ordinary requests which properties
  are accepted, which spec-declared response fields the live API never returns, and which sent
  properties always come back empty, and adds this as "LIVE API FACTS" to the attack prompts.
  `{{run_id}}` (unique per scan) is seeded into every cache for ids/names.
- `EchoCheck`: a property that no ordinary request sends, injected in a successful (2xx) write and
  read back with the same value, is confirmed deterministically (alert evidence `deterministic
  echo`), so a finding no longer depends on the LLM's `matching` naming the right property.
- Mass Assignment prompts: one injected property per write, the matching must name that property;
  no dataset-specific examples.

### Fixed
<<<<<<< HEAD
- Deterministic over-posting probes no longer fail on APIs that reject sample array elements
  (e.g. `rentedBook: ["1"]` answered with 400, so no probe ever wrote anything): probes now send
  empty arrays first and retry once with one-element arrays when a write is answered 400/422.
- `EchoCheck` compares numbers numerically, so an injected `balance: 987654` read back as
  `987654.0` is confirmed.
- Confirmed Mass Assignment/BOLA findings never produced a ZAP alert: ZAP rejected the alert
  reference (`llmscan-1`) because it must start with the plugin id. References are now `60000-1`
  and `60001-1`.
=======
- Confirmed Mass Assignment/BOLA findings never produced a ZAP alert: ZAP rejected the alert
  reference (`llmscan-1`) because it must start with the plugin id. References are now `60000-1`
  and `60001-1`.
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
### Fixed
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
- Preserve the request body when the LLM emits it as a JSON object (or array) instead of a string;
  previously the body was silently dropped (empty body), causing logins and other requests to fail
  and preventing values from being extracted into the request cache.
- The `match` evaluation result (criteria plus the matching evidence) is now printed in full to the
  Output panel on every request that declares confirmation criteria, so the flag that confirms the
  vulnerability is clearly visible in the logs. Removed verbose dumps (whole spec / request cache)
  and fixed the LLM response size log that previously printed the entire response body.

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
=======
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
