FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -m lab
COPY app.py .
USER lab
CMD ["python", "app.py"]
