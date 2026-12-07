# references – 7 target apps (Docker)

Source/compose of the 7 lab targets, copied without `node_modules`, `bin`, `obj`, `vendor`, `.git`
so the folder can be moved to Windows (Docker Desktop) and built there.
Requires Docker Desktop with Compose v2. Run from PowerShell inside each folder.
`.gitattributes` forces LF line endings (needed for `.sh` files copied into Linux containers).

| # | Folder | Type | Ports | Run |
|---|--------|------|-------|-----|
| 1 | `VAmPI/` | Flask API – vulnerable `:5001`, secure `:5002` | 5001 / 5002 | `docker compose up -d --build` |
| 2 | `OWASP/` | Spring Boot library API – vulnerable `:18083`, fixed `:18082` | 18083 / 18082 | `docker compose up -d --build` |
| 3 | `ToggleAPI/ToggleAPI/` | ASP.NET Core 2.1 + MySQL + Redis | 5000, 3306, 6380 | `docker compose up -d --build` |
| 4 | `Flowise-3.0.12/` | Flowise 3.0.12 (build from root `Dockerfile`) | 3000 | `docker build -t flowise-vuln:3.0.12 .` then `docker run -p 3000:3000 flowise-vuln:3.0.12` |
| 5 | `open-webui-0.9.2/` | Open WebUI 0.9.2 (build from root `Dockerfile`) | 8080 | `docker build -t openwebui-vuln:0.9.2 .` then `docker run -p 3000:8080 openwebui-vuln:0.9.2` |
| 6 | `langflow/` | Langflow 1.0.12 (CVE-2024-7297), pulls image `langflowai/langflow:1.0.12` | 7860 (fixed 7861) | `docker compose up -d` ; fixed: `docker compose --profile fixed up -d` |
| 7 | `vikunja/` | Vikunja 2.3.0 (vulnerable), pulls image; fixed 2.7.1 | 3456 (fixed 3457) | `docker compose up -d` ; fixed: `docker compose --profile fixed up -d` |

Notes
- Flowise and Open WebUI builds are heavy (5–6 GB images, 10+ min, 8 GB+ RAM). Open WebUI's
  own `docker-compose.yaml` also exists if you prefer compose.
- `langflow/` and `vikunja/` contain only compose + OpenAPI spec; the app code comes from Docker Hub images.
- Run one stack at a time if RAM is tight; ToggleAPI's MySQL uses host port 3306.
- Stop: `docker compose down` (add `-v` to wipe data volumes).
