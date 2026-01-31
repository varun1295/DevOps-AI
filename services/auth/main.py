from fastapi import FastAPI
app = FastAPI(title="Auth Service", description="This service is responsible for authentication and authorization.", version="1.0.0")

@app.get("/health")

def health():
    """
    Health check endpoint for the Auth service.

    Returns:
        dict: JSON response indicating service health status.
    """
    return {"status": "ok", "service": "Auth Service"}