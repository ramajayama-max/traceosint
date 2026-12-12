from fastapi.testclient import TestClient
from app.main import app

def test_health_and_catalog():
    with TestClient(app) as client:
        assert client.get("/health").json()["status"]=="ok"
        assert len(client.get("/api/catalog").json()["free_local"])>=8

def test_case_evidence_exportable():
    with TestClient(app) as client:
        created=client.post("/api/cases",json={"title":"Test investigation","description":"Automated test"})
        assert created.status_code==201
        cid=created.json()["id"]
        result=client.post(f"/api/cases/{cid}/run",json={"entity_type":"email","query":"analyst@example.org"})
        assert result.status_code==200
        ev=client.get(f"/api/cases/{cid}").json()["evidence"]
        assert len(ev)==1 and len(ev[0]["sha256"])==64
        assert ev[0]["raw"]["mailbox_verified"] is False

def test_reject_private_ip_and_bad_email():
    with TestClient(app) as client:
        cid=client.post("/api/cases",json={"title":"Validation case"}).json()["id"]
        assert client.post(f"/api/cases/{cid}/run",json={"entity_type":"ip","query":"127.0.0.1"}).status_code==400
        assert client.post(f"/api/cases/{cid}/run",json={"entity_type":"email","query":"not-an-email"}).status_code==400
