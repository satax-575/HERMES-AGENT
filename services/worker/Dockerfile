FROM python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN groupadd -g 10001 worker && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin worker \
    && mkdir -p /app \
    && chown -R worker:worker /app

WORKDIR /app
COPY --chown=worker:worker worker.py /app/

# Remove shell and network utility binaries so the worker has zero shell tools
RUN /usr/local/bin/python3 -c 'import os; [os.unlink(p) for p in ["/bin/sh","/bin/dash","/bin/bash","/bin/rbash","/usr/bin/sh","/usr/bin/dash","/usr/bin/bash","/usr/bin/curl","/usr/bin/wget","/usr/bin/nc","/usr/bin/netcat","/usr/bin/socat","/usr/bin/ssh","/usr/bin/env"] if os.path.lexists(p)]'

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001
ENTRYPOINT ["/usr/local/bin/python3", "/app/worker.py"]
