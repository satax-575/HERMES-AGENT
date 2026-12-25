FROM python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN groupadd -g 10006 adapter && useradd -u 10006 -g 10006 -M -s /usr/sbin/nologin adapter \
    && mkdir -p /app \
    && chown -R adapter:adapter /app

WORKDIR /app
COPY --chown=adapter:adapter adapter_common.py instagram_executor.py linkedin_reader_guard.py media_staging.py entrypoint.py /app/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10006:10006
ENTRYPOINT ["python3", "/app/entrypoint.py"]
