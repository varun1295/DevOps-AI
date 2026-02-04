from fastapi.testclient import TestClient
from fastapi import FastAPI
import os
import socket

app = FastAPI()

@app.get("/")
def root():
    return {
        "message": "Hello from Kubernetes!",
        "hostname": socket.gethostname(),
        "environment": os.getenv("ENV", "dev")
    }

@app.get("/health")
def health():
    return {"status": "ok"}

client = TestClient(app)

def test_root_endpoint():
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["message"] == "Hello from Kubernetes!"
    assert "hostname" in data
    assert data["environment"] in ["dev", "prod"]

def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

def test_root_hostname_not_empty():
    response = client.get("/")
    data = response.json()
    assert data["hostname"] is not None
    assert isinstance(data["hostname"], str)
    assert len(data["hostname"]) > 0

