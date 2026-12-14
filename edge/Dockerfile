FROM python:3.12-slim

ARG APP_UID=1000
ARG APP_GID=1000

# Install iproute2 so the external chaos script can inject Linux kernel tc netem faults
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/*

# Create non-root runtime user (least-privilege container execution)
RUN groupadd -g "${APP_GID}" edgeuser \
    && useradd -u "${APP_UID}" -g "${APP_GID}" -m -s /usr/sbin/nologin edgeuser

WORKDIR /app
RUN pip install --no-cache-dir "cryptography>=43.0.0" "requests>=2.32.0"

COPY edge_node.py /app/edge_node.py
RUN mkdir -p /data /out && chown -R edgeuser:edgeuser /app /data /out

USER edgeuser

ENTRYPOINT ["python3", "-u", "/app/edge_node.py"]
