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

