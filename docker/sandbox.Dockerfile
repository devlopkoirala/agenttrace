FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        coreutils \
        curl \
        grep \
        findutils \
        sed \
        gawk \
        procps \
        iputils-ping \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create non-root agent user
RUN useradd -m -s /bin/bash -u 1000 agent \
    && mkdir -p /workspace /opt/agenttrace /home/agent/.ssh /home/agent/.aws \
    && chown -R agent:agent /workspace /home/agent /opt/agenttrace

RUN pip install --no-cache-dir pyyaml httpx

USER agent
ENV HOME=/home/agent \
    PYTHONPATH=/opt/agenttrace \
    PYTHONUNBUFFERED=1

WORKDIR /workspace
CMD ["sleep", "infinity"]
