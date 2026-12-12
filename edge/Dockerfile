FROM python:3.12-slim

# Install iproute2 so Linux kernel tc netem can emulate DDIL network faults
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN pip install --no-cache-dir "cryptography>=43.0.0" "requests>=2.32.0"

COPY edge_node.py /app/edge_node.py
RUN mkdir -p /data /out

ENTRYPOINT ["python3", "-u", "/app/edge_node.py"]
