FROM python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN groupadd -g 10003 console && useradd -u 10003 -g 10003 -M -s /usr/sbin/nologin console \
    && mkdir -p /app \
    && chown -R console:console /app

WORKDIR /app
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=console:console console.py assistant.js bg-mountain.jpg /app/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10003:10003
ENTRYPOINT ["/usr/local/bin/python3", "/app/console.py"]
