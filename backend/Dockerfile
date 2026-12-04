FROM python:3.12-slim
WORKDIR /srv
COPY pyproject.toml constraints.txt ./
COPY app app
COPY alembic alembic
COPY alembic.ini .
RUN pip install --no-cache-dir -c constraints.txt . && useradd -m app && mkdir -p /var/lib/spider && chown app:app /var/lib/spider
USER app
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
