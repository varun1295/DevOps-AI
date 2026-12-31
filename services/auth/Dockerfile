# syntax=docker/dockerfile:1
# Build stage
FROM python:3.15-slim AS builder
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv --without-pip /opt/venv


COPY services/auth/requirements.txt /tmp/requirements.txt
RUN /usr/local/bin/python -m pip --python /opt/venv/bin/python install -r /tmp/requirements.txt
#Ship stage
FROM python:3.15-slim 

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

RUN /usr/local/bin/python -m pip uninstall -y pip

RUN groupadd --system --gid 10001 auth \
 && useradd --system --uid 10001 --gid auth --no-create-home --shell /usr/sbin/nologin auth

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY services/auth/ services/auth/

USER 10001
EXPOSE 8000

CMD ["uvicorn", "services.auth.main:app", "--host", "0.0.0.0", "--port", "8000"]
