from fastapi import FastAPI
import os
import socket
import uvicorn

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

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8080)

