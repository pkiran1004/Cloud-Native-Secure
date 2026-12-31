from fastapi import FastAPI

app = FastAPI(title="Cloud Native Secure — Protected API", version="1.0.0")


@app.get("/")
def root():
    return {"service": "security-demo-api", "status": "healthy"}


@app.get("/health")
def health():
    return {"status": "ok"}
