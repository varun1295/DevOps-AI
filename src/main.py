# pylint: disable=missing-module-docstring
import os
import socket
from fastapi import FastAPI

app = FastAPI()
@app.get("/")
def root():
    """
    Root endpoint that returns a greeting message with pod hostname and environment info.

    Returns:
        dict: JSON response containing a greeting message, current hostname,
              and environment variable (defaults to "dev" if ENV not set).
    """
    return {
        "message": "Hello from Kubernetes!",
        "hostname": socket.gethostname(),
        "environment": os.getenv("ENV", "dev")
    }

@app.get("/health")
def health():
    """
    Health check endpoint for the FastAPI application.

    Returns:
        dict: JSON response indicating service health status.
    """
    return {"status": "ok"}
