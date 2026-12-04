FROM python:3.12-alpine
RUN apk add --no-cache git && git clone --depth 1 --branch 1.8.11 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap \
    && adduser -D -u 10001 scan
USER scan
ENTRYPOINT ["python3", "/opt/sqlmap/sqlmap.py"]
