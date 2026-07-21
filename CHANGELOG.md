# Changelog

## Unreleased
### Added
- Initial version: import an OpenAPI file, analyze it with a fully custom LLM prompt, manually
  parse the returned JSON into HTTP request sequences, and feed them into ZAP's History /
  Sites Tree for scanning. Fully isolated from the official `llm` add-on (no shared code or
  dependency).
