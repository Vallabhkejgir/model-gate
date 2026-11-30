FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd -g 10001 modelgate && \
    useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin modelgate && \
    mkdir -p /app /data /run/model-gate && \
    chown -R 10001:10001 /app /data /run/model-gate && \
    chmod 0750 /data /run/model-gate

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY app /app/app
COPY cli.py /app/cli.py
RUN chown -R 10001:10001 /app && chmod -R a-w /app

USER 10001:10001

CMD ["sh", "-c", "umask 0007 && exec uvicorn app.main:app --uds /run/model-gate/uvicorn.sock --no-server-header --no-access-log --no-date-header --limit-concurrency 64 --limit-max-requests 5000 --timeout-keep-alive 15"]
