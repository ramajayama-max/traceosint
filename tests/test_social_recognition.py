from app.social_recognition import (
    USERNAME_RE, _normalize_urls, engine_catalog, run_recognition
)
import pytest

def test_username_validation():
    assert USERNAME_RE.fullmatch("alice.dev_42")
    assert not USERNAME_RE.fullmatch("../alice")
    assert not USERNAME_RE.fullmatch("a")

def test_normalize_urls_deduplicates_hosts_and_marks_leads():
    rows = _normalize_urls([
        "https://github.com/alice",
        "https://github.com/alice?ref=foo",
        "javascript:alert(1)",
        "http://localhost/admin",
    ], "alice", "test")
    assert len(rows) == 1
    assert rows[0]["confidence"] == "lead"
    assert rows[0]["status"] == "candidate"

def test_catalog_has_five_recognition_options():
    rows = engine_catalog()
    assert {x["id"] for x in rows} == {
        "maigret", "sherlock", "blackbird", "social_analyzer", "native"
    }

@pytest.mark.asyncio
async def test_invalid_engine_is_rejected():
    with pytest.raises(ValueError):
        await run_recognition("alice", ["unknown"])

def test_maigret_ndjson_urls_are_extractable():
    from app.social_recognition import _extract_urls
    rows = []
    _extract_urls({"url_user": "https://example.org/alice"}, rows)
    assert rows == ["https://example.org/alice"]
