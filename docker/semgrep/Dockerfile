FROM python:3.12-slim
RUN pip install --no-cache-dir semgrep==1.95.0 && useradd -m -u 10001 scan
USER scan
ENTRYPOINT ["semgrep"]
