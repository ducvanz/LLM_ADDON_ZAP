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
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
>>>>>>> 1deafddf50fd90a46b877d1348704306b5201f40
>>>>>>> 05a7c9794622b8b51819685823b98a0c581ad629
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
- Vulnerability confirmation: the LLM declares a `match` map (plus optional `match_status` and
  `match_headers`) per request; after executing a sequence the add-on evaluates every criterion
  against the actual response body/status/headers and sets a confirmation flag. Report creation
  and ZAP rule mapping are not yet implemented.

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
- Defaults file `llmscan.env` (endpoint, model, multiple API keys) loaded at ZAP start; searched in `$LLMSCAN_ENV_FILE`, the ZAP home, the working directory and `~/.ZAP`.
- Deterministic Mass Assignment probes planned from the spec (privileged response fields missing from write bodies, e.g. an undocumented `admin` flag), run before the LLM rounds in both the dialog and the API.
- "-" button on the scan dialog to hide it (non-modal) while the scan keeps running.

### Changed
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
- `OpenApiExtractor` resolves `anyOf`/`oneOf` schemas (OpenAPI 3.1's way of writing `Optional[T]`, e.g. Pydantic/FastAPI) to their real, non-null branch instead of a generic "any" type; previously every optional boolean/array/object field in a spec silently fell back to "any", which made the deterministic planner fill it with a plain string and get many writes rejected (422) for reasons unrelated to the property actually under test.
- New deterministic probe type: an id-collision check. For any write whose own schema lets the client set an "id"-like field, two independent writes claim the same id with a different value in some other declared field; if a later read shows the SECOND write's value, nothing enforced that the id was unique or owned by whoever sent the first write - a stronger, more general Mass Assignment signal than a single write's property merely being echoed, and the one that catches a write silently overwriting someone else's resource. Confirmed through a new `EchoCheck.findOverwrite`, corroborated by the same decoy check as every other finding.
- `EchoCheck.find` also accepts the write's own 2xx response as evidence, not only a later GET: many APIs return the created/updated resource directly, and unlike a later read this cannot be defeated by a read that happens to be scoped to "my own records" (and so stops showing the record once its ownership field has been overwritten).
- Within a property category, a field that records WHO performed or owns a record (`user_id`, `author_id`, `submitted_by`...) is now tried before one that merely references another resource (`model_id`, `category_id`...): the former is a direct identity-spoofing signal, the latter rarely is.
- A resource whose write schema structurally accepts arbitrary extra fields (`additionalProperties:true`) gets more than the usual one deterministic-probe slot per pass, since that signal alone already marks it as unusually likely to be vulnerable; a probe's reader search also tries more same-resource GET endpoints (not just the first couple), since an admin-only or ownership-scoped listing can fail for the session a probe runs as while a sibling listing of the very same resource would not.
- Headers a scenario's own auth guard injects are now ALL kept as that scenario's "credential headers" for corroboration replay, not only ones whose name looks like a credential: some apps route authentication on a plain marker header (e.g. Flowise's `x-request-from: internal`, which switches its check from a public API-key path to the UI's own cookie session) that a name-based filter would otherwise drop, silently weakening corroboration to "inconclusive".
- Generic anti-false-positive check for every Mass Assignment confirmation (deterministic echo and LLM-verified alike): the same successful write is repeated with one extra, impossible-to-collide property ("decoy"); if the decoy also comes back on read-back, the endpoint merely echoes arbitrary input and the finding is downgraded, regardless of which property or application is involved. A privilege claim is still, additionally, corroborated by replaying a read that was denied to an ordinary user.
- `additionalProperties: true` (Pydantic `extra="allow"`/FastAPI free-form bodies, and any equivalent open JSON Schema) is now kept through extraction instead of discarded. The deterministic planner visits such a write's resource before the probe budget can run out on a large spec, and the live-facts memo names these endpoints to the LLM as high-priority Mass Assignment targets (an endpoint whose schema structurally accepts any field name, independent of whether a response happens to echo one).
- Mass Assignment prompts no longer put privilege/admin first: scenarios are spread over privilege, identity (id, user_id, owner_id), financial (balance, credit, price, quota), workflow state and audit fields, with at most one privilege scenario per response. The live-facts memo reports which property categories were already injected and which are still missing.
- Deterministic probes pick candidates round-robin across property categories (new `PropertyCategory`) and also test a client-chosen identifier unique per scenario.
- Each scenario now draws its own `run_id`, constant inside the scenario, so accounts and objects created by different scenarios never collide.
- A scenario's own registration/login no longer carries the shared pre-authenticated session's credentials; credential aliases it extracts (e.g. `auth_token`) are renamed per scenario (`auth_token_<run_id>`) so they cannot be confused with the shared session. A failed own login blocks verification of the scenario.
- Verification is blocked when the response belongs to another account than the scenario's own (unless the id was one the scenario itself injected).
- Scenarios that log in as an account they never registered, or with undefined placeholders such as `{{test_username}}`, are dropped before anything is sent.
- The accepted/rejected registration and login request shapes learned during the scan are added to the live-facts memo sent with every LLM call; a registration that omits a field an accepted signup required is completed with it.
- A confirmed privilege finding (role/admin/permission...) is downgraded unless a read that was denied to an ordinary user succeeds with the scenario's own credentials.
- The generated recon registration uses a valid URL for image/avatar/url fields; `test_username` falls back to the email when the registration has no username.
- Response parsing no longer aborts the scan when Jackson cannot build a parse exception (`NoClassDefFoundError` after an add-on hot replace).

- Prompts now require the final `matching` to describe evidence of the vulnerability and forbid "safe outcome" checks (404, ignored, rejected); the verifier answers `fail` for such checks. Prevents scenarios whose success would raise a false alert (and whose failure would hide a real one).
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
- Prompts now require the final `matching` to describe evidence of the vulnerability and forbid "safe outcome" checks (404, ignored, rejected); the verifier answers `fail` for such checks. Prevents scenarios whose success would raise a false alert (and whose failure would hide a real one).
=======
>>>>>>> bf437587d7e06afddab210cbbe4ea5577cef0441
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
- Mass Assignment confirmation ignores properties the spec documents in request bodies and only accepts a match inside a list when the record belongs to the written one; prompts no longer discourage testing `admin`.
- Large OpenAPI scans now prioritize authentication operations in the first LLM batches and bound each endpoint batch to a conservative 5,400-token input budget, leaving room for system instructions, memo, and output within the requested 8,000-token limit.
- Shared scan memo updates now retain only compact round/tag counters and confirmation state; live response bodies, headers, credentials, tokens, and verbose result details are excluded. Per-batch memo includes the compact reusable auth endpoints/schema and the verified session/cache placeholder guidance so protected endpoints can be exercised without repeating credentials.

<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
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
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
=======
<<<<<<< HEAD
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
- A scenario whose own registration/login failed kept sending the pre-authenticated user's
  credentials (the seeded `auth_token`, and the session headers from the user's login curl or
  typed auth headers were added to every request without its own), so it could be confirmed
  while acting as the wrong user. New `ScenarioAuthGuard`: once a scenario performs its own login
  step, credential headers of the pre-authenticated session (`Authorization`, `Cookie`, API-key/
  token-like headers) are no longer added implicitly (non-credential headers such as
  `x-request-from` are kept), a successful cookie login becomes the scenario's own cookie
  session, the login's `extract` aliases are cleared before it is sent (so a failed login leaves
  `{{auth_token}}` unresolved instead of resolving to the seeded token), and if any own login
  fails, the scenario's checks are reported as not confirmed and the seeded credential aliases
  (e.g. `auth_token`) are removed from its cache, so an explicit `{{auth_token}}` cannot stand in
  for the failed login either. The add-on's `HttpSender` no longer uses ZAP's global HTTP state,
  so cookies from another login are not attached. Works for both the login-curl and the
  typed-header authentication modes. Prompts tell the LLM to store a scenario user's token
  under a new alias and send it explicitly.
- Each attack/verification scenario's `RequestCache` is now explicitly discarded
  (`RequestCache#clearAfterSequence`) once the scenario finishes running, instead of only ever
  being replaced by a fresh instance for the next one. This closes off any path (now or after a
  future refactor) for a value one scenario extracted to be read by a different, unrelated
  scenario that happens to declare an `extract` alias with the same name for a different object,
  which could otherwise make a later scenario silently confirm a vulnerability against the wrong
  object. Baseline/auth sequences (whose caller reads the token/cookies out of the cache right
  after it returns) are unaffected. Prompts (BOLA and Mass Assignment) now also explicitly tell
  the LLM that every sequence runs with its own cache and must create/extract everything it needs
  itself, never assuming or reusing another sequence's alias.
<<<<<<< HEAD
=======
=======
<<<<<<< HEAD
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
- Deterministic over-posting probes no longer fail on APIs that reject sample array elements
  (e.g. `rentedBook: ["1"]` answered with 400, so no probe ever wrote anything): probes now send
  empty arrays first and retry once with one-element arrays when a write is answered 400/422.
- `EchoCheck` compares numbers numerically, so an injected `balance: 987654` read back as
  `987654.0` is confirmed.
- Confirmed Mass Assignment/BOLA findings never produced a ZAP alert: ZAP rejected the alert
  reference (`llmscan-1`) because it must start with the plugin id. References are now `60000-1`
  and `60001-1`.
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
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
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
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
>>>>>>> de68eeaf1abf852b57ce66e3690abf206dbb9be3
>>>>>>> 14f7d94e5cfb62213e687e4e4317c07f21a62df6
