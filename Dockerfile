FROM python:3.12-slim

# Unprivileged user with no sudo, no host mounts, and writable /workspace tmpfs at runtime.
RUN groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/agent --shell /bin/sh agent \
    && mkdir -p /workspace \
    && chown 1000:1000 /workspace

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    TMPDIR=/tmp \
    PATH=/usr/local/bin:/usr/bin:/bin

WORKDIR /workspace
USER 1000:1000

# Stay alive idly while individual tool calls run via `docker exec`.
CMD ["sleep", "infinity"]