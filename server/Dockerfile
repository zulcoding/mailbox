FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY mailbox_mcp.py .
COPY static ./static
RUN chmod -R a+rX /app && useradd -m mailbox && mkdir -p /data && chown mailbox:mailbox /data
USER mailbox
EXPOSE 8765
CMD ["python", "mailbox_mcp.py"]
