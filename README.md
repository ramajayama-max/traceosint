# TraceOSINT

Evidence-first, open-source OSINT investigation workspace. Create cases, run low-impact public lookups, preserve source-linked observations, and export a case evidence ledger.

> Responsible use: investigate public information and systems you own or are authorized to assess. A matching username, IP, domain or email is a lead—not proof of identity. Never access private accounts, collect passwords, bypass controls or harass individuals.

## MVP
- Case creation and management
- Passive DNS lookups (A/AAAA, MX, NS, TXT)
- Public RDAP domain and IP registration lookups
- Low-volume public profile URL checks across supported public platforms
- Phase 1 social recognition adapters for Maigret, Sherlock, Blackbird, Social Analyzer and native checks
- Email syntax validation only; no account enumeration
- Evidence ledger with source, timestamp, confidence and SHA-256 digest
- JSON case export and evidence entity graph
- Local open-source tool catalogue and optional API provider directory
- No API keys required for built-in checks

## Run locally
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000. Health: /health.

## Phase 1 social recognition

See [docs/SOCIAL_RECOGNITION.md](docs/SOCIAL_RECOGNITION.md) for architecture, isolated engine installation, executable configuration and API usage. The engines are optional and run sequentially to limit memory pressure. The web image does not install heavyweight OSINT scanners. Run `bash scripts/install-social-tools.sh` on a dedicated Linux worker for the pipx-managed engines; install Blackbird separately as documented.

Engine availability: `GET /api/social-recognition/tools`. Run recognition from a case with `POST /api/cases/{case_id}/social-search`.

## Docker
```bash
docker build -t traceosint .
docker run --rm -p 8000:8000 -v traceosint-data:/data -e DATABASE_PATH=/data/traceosint.db traceosint
```

## Render
Connect this repository in Render and deploy its Blueprint. Free instances can sleep and local storage is ephemeral. Use persistent storage or PostgreSQL for durable evidence. Do not use the demo deployment for sensitive investigations.

Set APP_USERNAME and APP_PASSWORD as Render environment variables to enable the optional single-user Basic Auth gate. This is not multi-user authentication or tenant isolation.

## Optional provider keys
Built-in checks require no credentials. Optional providers are configured server-side:
- OPENROUTER_API_KEY
- GEMINI_API_KEY
- TAVILY_API_KEY

Obtain keys from providers directly. Never commit .env files or shared/leaked credentials.

## Security limitations
This MVP is a single-user prototype, not production-hardened for public multi-user use. It lacks role-based access, tenant isolation, CSRF protection, durable job queue and persistent encrypted storage. See SECURITY.md.

## Licence
MIT for this project. Each integrated upstream tool retains its own licence and terms.
