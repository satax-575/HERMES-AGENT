FROM python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN groupadd -g 10005 gmailexec && useradd -u 10005 -g 10005 -M -s /usr/sbin/nologin gmailexec \
    && mkdir -p /app \
    && chown -R gmailexec:gmailexec /app

WORKDIR /app
COPY requirements.txt /app/
RUN /usr/local/bin/python3 -m pip install --no-cache-dir --require-hashes -r /app/requirements.txt

COPY --chown=gmailexec:gmailexec executor.py /app/

RUN /usr/local/bin/python3 -c 'import os; [os.unlink(p) for p in ["/bin/sh","/bin/dash","/bin/bash","/bin/rbash","/usr/bin/sh","/usr/bin/dash","/usr/bin/bash","/usr/bin/curl","/usr/bin/wget","/usr/bin/nc","/usr/bin/netcat","/usr/bin/socat","/usr/bin/ssh","/usr/bin/env"] if os.path.lexists(p)]'

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10005:10005
ENTRYPOINT ["/usr/local/bin/python3", "/app/executor.py"]
