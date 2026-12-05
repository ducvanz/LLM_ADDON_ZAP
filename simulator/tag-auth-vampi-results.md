# VAmPI tag plus memo verification results

Date: 2026-10-17 15:31:11 +07:00
Dataset: simulator/openapi_vampi.json
Target: http://localhost:5002
Prompt contract test: `books` API chunk contains only the `books` tag operations; the shared memo contains exact `users` register/login API schemas and Bearer token guidance. JUnit asserts this in attack, reconnaissance, and repair prompts.
Live cross-tag sequence: `users` POST /users/v1/register -> `users` POST /users/v1/login -> `books` POST /books/v1 -> authenticated GET /books/v1/{book_title}. Credentials and tokens are not recorded.

- Run 1: PASS; registration=success; login=success; create book=success; retrieved=llmscan_verified_book_fdccb1fbfc; secret matched=True
- Run 2: PASS; registration=success; login=success; create book=success; retrieved=llmscan_verified_book_fe01e91316; secret matched=True
- Run 3: PASS; registration=success; login=success; create book=success; retrieved=llmscan_verified_book_4354ed1c41; secret matched=True

Successful cross-tag auth cycles: 3 / 3