FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/mirage/src \
    MIRAGE_IN_CONTAINER=1 \
    MIRAGE_HOST=0.0.0.0 \
    MIRAGE_PORT=8741 \
    MIRAGE_SHELL_PORT=8742 \
    MIRAGE_ADMIN_PORT=8743 \
    MIRAGE_LEDGER=/var/lib/mirage/ledger.sqlite \
    MIRAGE_TELEMETRY=/var/lib/mirage/events.jsonl

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin mirage \
    && mkdir -p /opt/mirage /var/lib/mirage \
    && chown -R mirage:mirage /opt/mirage /var/lib/mirage

WORKDIR /opt/mirage
COPY --chown=mirage:mirage src /opt/mirage/src
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh

VOLUME ["/var/lib/mirage"]
EXPOSE 8741 8742 8743

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8741/health', timeout=2).read()"]

ENTRYPOINT ["/entrypoint.sh"]
CMD ["python", "-m", "mirage"]
