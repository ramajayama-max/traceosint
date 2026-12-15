# Trace Phase 1 — Social recognition

Trace runs independent, optional username-recognition engines and merges their output into the case evidence ledger. This module checks public profile URLs and consumes output from local tools; it does not log in, access private accounts, bypass CAPTCHAs, use proxies to evade blocks, or attempt account recovery.

## Engines

| Engine | Adapter | Install / upstream |
|---|---|---|
| Maigret | JSON NDJSON report | [soxoj/maigret](https://github.com/soxoj/maigret) |
| Sherlock | Text report + stdout URL extraction | [sherlock-project/sherlock](https://github.com/sherlock-project/sherlock) |
| Blackbird | CLI stdout URL extraction | [p1ngul1n0/blackbird](https://github.com/p1ngul1n0/blackbird) |
| Social Analyzer | JSON CLI output (stdout fallback) | [qeeqbox/social-analyzer](https://github.com/qeeqbox/social-analyzer) |
| Native adapters | Direct, low-volume public profile URL checks | Built into Trace |

External tools remain optional and are not installed in the web app image. Install each in an isolated environment on a dedicated worker and expose its executable to the Trace worker. This avoids dependency conflicts and keeps the Oracle 1 GB web process small.

## Install on a Linux worker

Recommended: use a separate Python environment or pipx for each tool. Do not install all scanner dependencies into the FastAPI application's environment.

```bash
python3 -m pip install --user pipx
pipx ensurepath
pipx install maigret
pipx install sherlock-project
pipx install social-analyzer
```

Blackbird's upstream packaging and CLI can change. Follow its current README and set `TRACE_BLACKBIRD_BIN` to the installed executable or `blackbird.py` script. If using an isolated virtual environment, also set `TRACE_BLACKBIRD_PYTHON` to that environment's Python interpreter. Do not assume a third-party fork is interchangeable with the upstream project.

Set optional executable overrides when needed:

```bash
TRACE_MAIGRET_BIN=/home/trace/.local/bin/maigret
TRACE_SHERLOCK_BIN=/home/trace/.local/bin/sherlock
TRACE_BLACKBIRD_BIN=/opt/trace-tools/blackbird/blackbird.py
TRACE_BLACKBIRD_PYTHON=/opt/trace-tools/blackbird/venv/bin/python
TRACE_SOCIAL_ANALYZER_BIN=/home/trace/.local/bin/social-analyzer
TRACE_SOCIAL_ENGINE_TIMEOUT=180
```

The API reports an engine as `not_installed` if its executable is unavailable. Native checks need no installation.

## API

- `GET /api/social-recognition/tools` — engine availability and install hints.
- `POST /api/cases/{case_id}/social-search` — run selected engines.

Request body:

```json
{
  "username": "example_user",
  "engines": ["maigret", "sherlock", "blackbird", "social_analyzer", "native"]
}
```

Omit `engines` to select all five. Runs are sequential for external engines to reduce memory pressure on small hosts. Each external process has a configurable hard timeout. Native checks run with a small concurrency limit.

## Evidence interpretation

- Scanner hits are stored as `lead`, never as confirmed identity.
- Native HTTP 200 means only that a public URL responded. It does not establish that the account exists as a personal profile or belongs to the subject.
- HTTP 403, 429, redirects, network errors and other non-200/non-404 responses are inconclusive.
- Tools may return false positives, stale results or results from unrelated people with the same handle.
- Source URLs, engine name, collection time and SHA-256 evidence digest are retained.
- Check upstream licenses, terms, rate limits and platform policies before operating the scanners. Each upstream project retains its own license.

## Resource guidance

For a 1 GB RAM server, do not run multiple scanner processes concurrently. Keep the API process lightweight, set a conservative timeout, and preferably run scanner processes on a separate worker. The current integration intentionally serializes third-party engines.
