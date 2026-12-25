# mailbox-bridge image (deploy HOLD — see RUNBOOK.md)
FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir "mcp==1.30.0" \
 && useradd --system --no-create-home bridge \
 && mkdir -p /data && chown bridge /data && chmod 700 /data
# Explicit readable mode: source checkout may be 0660 root-owned,
# which the unprivileged bridge user could not read (Sol final P1).
COPY --chmod=0444 bridge.py /app/bridge.py
USER bridge
ENV MAILBOX_BRIDGE_HOST=0.0.0.0 \
    MAILBOX_BRIDGE_PORT=8790 \
    MAILBOX_BRIDGE_JOURNAL=/data/bridge-journal.json
EXPOSE 8790
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8790/health', timeout=4)"
CMD ["python3", "/app/bridge.py"]
