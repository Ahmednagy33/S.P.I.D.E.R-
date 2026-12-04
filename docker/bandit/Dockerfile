FROM python:3.12-alpine
RUN pip install --no-cache-dir bandit==1.7.10 && adduser -D -u 10001 scan
USER scan
ENTRYPOINT ["bandit"]
