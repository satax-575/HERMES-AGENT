FROM python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN groupadd -g 10004 gmailconn && useradd -u 10004 -g 10004 -M -s /usr/sbin/nologin gmailconn \
    && mkdir -p /app \
    && chown -R gmailconn:gmailconn /app

WORKDIR /app
COPY requirements.txt /app/
RUN /usr/local/bin/python3 -m pip install --no-cache-dir --require-hashes -r /app/requirements.txt

COPY --chown=gmailconn:gmailconn sanitizer.py connector.py /app/

# Remove shell and network utility binaries so connector has minimal surface
RUN /usr/local/bin/python3 -c 'import os; [os.unlink(p) for p in ["/bin/sh","/bin/dash","/bin/bash","/bin/rbash","/usr/bin/sh","/usr/bin/dash","/usr/bin/bash","/usr/bin/curl","/usr/bin/wget","/usr/bin/nc","/usr/bin/netcat","/usr/bin/socat","/usr/bin/ssh","/usr/bin/env"] if os.path.lexists(p)]'

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10004:10004
ENTRYPOINT ["/usr/local/bin/python3", "/app/connector.py"]
