"""Local-first social username recognition adapters for Trace.

External scanners are optional executables. They are invoked without a shell,
with bounded runtime/output, and their findings are always stored as leads.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

import httpx

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{2,30}$")
URL_RE = re.compile(r"https?://[^\s\]\[\)\}\"'<>]+", re.I)
MAX_OUTPUT = 2_000_000
ENGINE_TIMEOUT = int(os.getenv("TRACE_SOCIAL_ENGINE_TIMEOUT", "180"))

PLATFORMS = {
    "GitHub": "https://github.com/{username}",
    "GitLab": "https://gitlab.com/{username}",
    "Reddit": "https://www.reddit.com/user/{username}/",
    "Instagram": "https://www.instagram.com/{username}/",
    "TikTok": "https://www.tiktok.com/@{username}",
    "YouTube": "https://www.youtube.com/@{username}",
    "X": "https://x.com/{username}",
    "Facebook": "https://www.facebook.com/{username}",
    "Pinterest": "https://www.pinterest.com/{username}/",
    "Telegram": "https://t.me/{username}",
}

ENGINE_SPECS = {
    "maigret": {"label": "Maigret", "env": "TRACE_MAIGRET_BIN", "default": "maigret",
                "install": "pipx install maigret", "url": "https://github.com/soxoj/maigret"},
    "sherlock": {"label": "Sherlock", "env": "TRACE_SHERLOCK_BIN", "default": "sherlock",
                 "install": "pipx install sherlock-project", "url": "https://github.com/sherlock-project/sherlock"},
    "blackbird": {"label": "Blackbird", "env": "TRACE_BLACKBIRD_BIN", "default": "blackbird",
                  "install": "See docs/SOCIAL_RECOGNITION.md", "url": "https://github.com/p1ngul1n0/blackbird"},
    "social_analyzer": {"label": "Social Analyzer", "env": "TRACE_SOCIAL_ANALYZER_BIN", "default": "social-analyzer",
                        "install": "pipx install social-analyzer", "url": "https://github.com/qeeqbox/social-analyzer"},
}

def engine_path(engine: str) -> str | None:
    spec = ENGINE_SPECS[engine]
    configured = os.getenv(spec["env"], "").strip()
    if configured:
        return str(Path(configured).expanduser()) if Path(configured).expanduser().is_file() else shutil.which(configured)
    return shutil.which(spec["default"])

def engine_catalog() -> list[dict]:
    rows = []
    for key, spec in ENGINE_SPECS.items():
        path = engine_path(key)
        rows.append({"id": key, "name": spec["label"], "available": bool(path),
                     "executable": Path(path).name if path else None,
                     "install_hint": spec["install"], "url": spec["url"]})
    rows.append({"id": "native", "name": "Trace native adapters", "available": True,
                 "executable": "built-in", "install_hint": "No installation required",
                 "url": None, "platforms": list(PLATFORMS)})
    return rows

def _command(engine: str, executable: str, username: str, output_dir: Path) -> list[str]:
    if engine == "maigret":
        return [executable, username, "-J", "ndjson", "-fo", str(output_dir),
                "--no-color", "--no-progressbar", "--no-recursion",
                "--timeout", "12", "--top-sites", "200"]
    if engine == "sherlock":
        return [executable, username, "--output", str(output_dir / "sherlock.txt"),
                "--print-found", "--timeout", "12", "--no-color"]
    if engine == "blackbird":
        if executable.endswith(".py"):
            interpreter = os.getenv("TRACE_BLACKBIRD_PYTHON", sys.executable)
            return [interpreter, executable, "-u", username]
        return [executable, "-u", username]
    if engine == "social_analyzer":
        return [executable, "--cli", "--username", username, "--output", "json",
                "--profiles", "detected", "--filter", "good", "--metadata"]
    raise ValueError("Unknown engine")

def _extract_urls(value, output: list[str]) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, str) and (k.lower() in {"url", "link", "profile", "profile_url", "url_user"}):
                output.append(v)
            else:
                _extract_urls(v, output)
    elif isinstance(value, list):
        for item in value:
            _extract_urls(item, output)
    elif isinstance(value, str) and value.startswith(("http://", "https://")):
        output.append(value)

def _normalize_urls(candidates: list[str], username: str, engine: str) -> list[dict]:
    seen, findings = set(), []
    for candidate in candidates:
        candidate = candidate.rstrip(".,;:")
        try:
            parsed = urlparse(candidate)
            host = (parsed.hostname or "").lower()
            if parsed.scheme not in {"http", "https"} or not host or host in {"localhost"}:
                continue
            if host in seen:
                continue
            if not re.fullmatch(r"[a-z0-9.-]+", host):
                continue
            try:
                address = ipaddress.ip_address(host)
                if not address.is_global:
                    continue
            except ValueError:
                pass
            if parsed.username or parsed.password:
                continue
            seen.add(host)
            findings.append({"platform": host, "url": candidate, "username": username,
                             "engine": engine, "status": "candidate",
                             "confidence": "lead",
                             "note": "Scanner-reported public profile candidate; verify manually."})
        except ValueError:
            continue
    return findings

async def _run_process(engine: str, username: str) -> dict:
    executable = engine_path(engine)
    if not executable:
        return {"engine": engine, "status": "not_installed", "count": 0,
                "message": "Optional engine executable was not found on PATH."}
    with tempfile.TemporaryDirectory(prefix=f"trace-{engine}-") as tmp:
        outdir = Path(tmp)
        cmd = _command(engine, executable, username, outdir)
        try:
            safe_env = {key: os.environ[key] for key in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR") if key in os.environ}
            safe_env.update({"NO_COLOR": "1", "TERM": "dumb"})
            proc = await asyncio.create_subprocess_exec(
                *cmd, cwd=str(outdir), stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT, env=safe_env)
            async def read_limited():
                chunks, total, exceeded = [], 0, False
                while True:
                    chunk = await proc.stdout.read(65536)
                    if not chunk:
                        break
                    remaining = MAX_OUTPUT - total
                    if remaining > 0:
                        chunks.append(chunk[:remaining])
                        total += min(len(chunk), remaining)
                    if len(chunk) > remaining:
                        exceeded = True
                        proc.kill()
                        break
                await proc.wait()
                return b"".join(chunks), exceeded
            try:
                stdout, output_limited = await asyncio.wait_for(read_limited(), timeout=ENGINE_TIMEOUT)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                return {"engine": engine, "status": "timeout", "count": 0,
                        "message": f"Engine exceeded {ENGINE_TIMEOUT}s limit."}
            text = stdout.decode("utf-8", errors="replace")
            candidates: list[str] = []
            if engine == "maigret":
                for file in outdir.glob("*.json"):
                    try:
                        raw = file.read_text(encoding="utf-8")
                        try:
                            _extract_urls(json.loads(raw), candidates)
                        except json.JSONDecodeError:
                            for line in raw.splitlines():
                                try:
                                    _extract_urls(json.loads(line), candidates)
                                except json.JSONDecodeError:
                                    continue
                    except OSError:
                        continue
            elif engine == "sherlock":
                report = outdir / "sherlock.txt"
                if report.exists():
                    candidates.extend(URL_RE.findall(report.read_text(encoding="utf-8", errors="replace")))
                candidates.extend(URL_RE.findall(text))
            elif engine == "social_analyzer":
                try:
                    data = json.loads(text[text.find("{"):text.rfind("}") + 1])
                    _extract_urls(data, candidates)
                except (ValueError, json.JSONDecodeError):
                    candidates.extend(URL_RE.findall(text))
            else:
                candidates.extend(URL_RE.findall(text))
            findings = _normalize_urls(candidates, username, engine)
            status = "output_limited" if output_limited else "completed" if proc.returncode == 0 else ("partial" if findings else "error")
            return {"engine": engine, "status": status, "count": len(findings),
                    "message": "Results are candidates, not identity confirmation.",
                    "findings": findings, "exit_code": proc.returncode,
                    "output_excerpt": text[-1200:] if status in {"partial", "error"} else ""}
        except OSError as exc:
            return {"engine": engine, "status": "error", "count": 0,
                    "message": f"Could not start engine: {type(exc).__name__}."}

async def _native_checks(username: str) -> dict:
    headers = {"User-Agent": "TraceOSINT/0.2 (+public-profile-recognition; contact: administrator)"}
    findings, checks = [], []
    limits = asyncio.Semaphore(4)
    async with httpx.AsyncClient(timeout=7, follow_redirects=False, headers=headers) as client:
        async def check(platform: str, template: str):
            url = template.format(username=username)
            async with limits:
                try:
                    response = await client.get(url)
                    code = response.status_code
                    state = "reachable" if code == 200 else "not_found" if code == 404 else "inconclusive"
                    item = {"platform": platform, "url": url, "username": username,
                            "engine": "native", "status": state, "http_status": code,
                            "confidence": "lead",
                            "note": "HTTP reachability only; page ownership and identity are unverified."}
                    checks.append(item)
                    if code == 200:
                        findings.append(item)
                except httpx.HTTPError as exc:
                    checks.append({"platform": platform, "url": url, "username": username,
                                   "engine": "native", "status": "unavailable",
                                   "confidence": "none", "note": type(exc).__name__})
        await asyncio.gather(*(check(name, url) for name, url in PLATFORMS.items()))
    return {"engine": "native", "status": "completed", "count": len(findings),
            "message": f"Checked {len(checks)} public profile URLs. HTTP 200 is not proof of ownership.",
            "findings": findings, "checks": checks}

async def run_recognition(username: str, selected: list[str] | None = None) -> dict:
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("Username must be 2–30 letters, numbers, dot, underscore or hyphen.")
    selected = selected or ["maigret", "sherlock", "blackbird", "social_analyzer", "native"]
    allowed = set(ENGINE_SPECS) | {"native"}
    if not selected or len(selected) > len(allowed) or any(x not in allowed for x in selected):
        raise ValueError("Select one or more supported recognition engines.")
    # Keep third-party scanners serial on small servers; native URL checks run separately.
    results = []
    for engine in selected:
        if engine == "native":
            results.append(await _native_checks(username))
        else:
            results.append(await _run_process(engine, username))
    all_findings, seen = [], set()
    for result in results:
        for item in result.get("findings", []):
            key = (item.get("url", "").rstrip("/").lower(), item.get("engine"))
            if key not in seen:
                seen.add(key)
                all_findings.append(item)
    return {"username": username, "engines": results, "findings": all_findings,
            "count": len(all_findings),
            "notice": "A matching username or reachable profile is a lead, not proof of identity. Verify independently."}
