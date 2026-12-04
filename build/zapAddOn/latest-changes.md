### Added
- Initial version: import an OpenAPI file, analyze it with a fully custom LLM prompt, manually
  parse the returned JSON into HTTP request sequences, and feed them into ZAP's History /
  Sites Tree for scanning. Fully isolated from the official `llm` add-on (no shared code or
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
  dependency).
- Vulnerability confirmation: the LLM declares a `match` map (plus optional `match_status` and
  `match_headers`) per request; after executing a sequence the add-on evaluates every criterion
  against the actual response body/status/headers and sets a confirmation flag. Report creation
  and ZAP rule mapping are not yet implemented.

### Fixed
- Preserve the request body when the LLM emits it as a JSON object (or array) instead of a string;
  previously the body was silently dropped (empty body), causing logins and other requests to fail
  and preventing values from being extracted into the request cache.
- The `match` evaluation result (criteria plus the matching evidence) is now printed in full to the
  Output panel on every request that declares confirmation criteria, so the flag that confirms the
  vulnerability is clearly visible in the logs. Removed verbose dumps (whole spec / request cache)
<<<<<<< HEAD
  and fixed the LLM response size log that previously printed the entire response body.
=======
  and fixed the LLM response size log that previously printed the entire response body.
=======
  dependency).
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
