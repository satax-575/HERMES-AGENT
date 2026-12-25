FROM python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

RUN groupadd -g 10002 broker && useradd -u 10002 -g 10002 -M -s /usr/sbin/nologin broker \
    && mkdir -p /app /data /audit-anchor /backups \
    && chown -R broker:broker /app /data /audit-anchor /backups

WORKDIR /app
COPY --chown=broker:broker schema.py validation.py audit.py reconciler.py memory.py part5.py jobs_5e.py monitor_5f.py ask_5f.py productivity_p7.py part8.py part7_ext.py part6.py instagram_layer_a.py instagram_dispatch.py email_eval.py server.py cli.py /app/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10002:10002
ENTRYPOINT ["python3", "/app/server.py"]
