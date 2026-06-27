# =============================================================================
# Vault Clone — Distroless Multi-Stage Build
# =============================================================================
# SECURITY: Final image uses Google Distroless — no shell, no package manager.
# kubectl exec is impossible: no /bin/sh, /bin/bash, or any shell exists.
#
# $ kubectl exec -it vault-clone-xxx -- sh
# error: unable to start container process: exec: "sh": executable file not found
# =============================================================================

# Stage 1: Build — install dependencies
FROM python:3.11-slim AS builder
WORKDIR /build

COPY requirements.txt .
RUN pip install --no-cache-dir --target=/deps -r requirements.txt

COPY . .

# Stage 2: Final — Google Distroless Python (no shell)
FROM gcr.io/distroless/python3-debian12:nonroot

# Copy dependencies and app code
COPY --from=builder /deps /deps
COPY --from=builder /build/main.py /app/main.py
COPY --from=builder /build/templates /app/templates

WORKDIR /app
ENV PYTHONPATH=/deps
ENV PYTHONUNBUFFERED=1

EXPOSE 8080

# Distroless uses the Python entrypoint directly
ENTRYPOINT ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
