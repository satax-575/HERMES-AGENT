FROM python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN groupadd -g 10010 mockgmail && useradd -u 10010 -g 10010 -M -s /usr/sbin/nologin mockgmail \
    && mkdir -p /app && chown -R mockgmail:mockgmail /app

WORKDIR /app
COPY --chown=mockgmail:mockgmail mock_gmail.py /app/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10010:10010
ENTRYPOINT ["/usr/local/bin/python3", "/app/mock_gmail.py"]
